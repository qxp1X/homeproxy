//! Real sockets and TLS: which devices are inspected and when a device leaves inspection.
use super::resilience_tests::{
    assert_next_connect_tunnels, connect_through_host, untrusting_client_config, wait_for_close,
    IO_TIMEOUT,
};
use super::service_port_tests::{context, proxy_client, read_headers};
use super::tests::test_tls_inspection;
use super::*;
use crate::HttpsDeviceScope;

fn inspecting(scope: HttpsDeviceScope) -> Settings {
    Settings {
        cache_enabled: false,
        lan_auth_enabled: false,
        https_mode: HttpsMode::Inspect,
        https_device_scope: scope,
        https_inspection_scope: crate::HttpsInspectionScope::AllSupportedHosts,
        https_client_trust_acknowledged: true,
        ..Settings::default()
    }
}

async fn origin(last: u8) -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::new(127, 0, 0, last), 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn proxy(settings: Settings, directory: &std::path::Path) -> (ProxyHandle, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = spawn_proxy_with_listeners(
        settings,
        CacheStore::new(directory.join("cache")),
        Arc::new(Stats::default()),
        test_tls_inspection(directory),
        vec![listener],
        true,
    )
    .unwrap();
    (handle, port)
}

async fn reject_certificate(proxy_port: u16, origin: &TcpListener, origin_port: u16) {
    let host = origin.local_addr().unwrap().ip().to_string();
    let stream = connect_through_host(proxy_port, origin, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(untrusting_client_config());
    let name = rustls::pki_types::ServerName::try_from(host).unwrap();
    assert!(timeout(IO_TIMEOUT, connector.connect(name, stream))
        .await
        .unwrap()
        .is_err());
    // The proxy decides after reading the alert.
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn a_device_nobody_selected_gets_an_untouched_tunnel_on_its_first_connection() {
    for scope in [
        HttpsDeviceScope::SelectedDevices,
        HttpsDeviceScope::AllDevices,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut context = context(directory.path(), inspecting(scope)).await;
        // This address belongs to a selected profile, but nobody proved it is that device.
        context.settings.device_profiles = vec![serde_json::from_value(serde_json::json!({
            "id": "phone", "name": "Phone", "username": "phone_user",
            "password": "0123456789abcdef", "ips": ["192.168.1.123"],
        }))
        .unwrap()];
        context.settings.https_inspect_profiles = vec!["phone".into()];
        let destination: SocketAddr = "93.184.216.12:443".parse().unwrap();
        context
            .resolver
            .map_test_dial(destination, origin.local_addr().unwrap());
        let shutdown = context.clone();
        let (mut client, server) = proxy_client(context, None).await;
        client
            .write_all(b"CONNECT 93.184.216.12:443 HTTP/1.1\r\nHost: 93.184.216.12:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_headers(&mut client).await.starts_with("HTTP/1.1 200"));
        client.write_all(b"client-hello-bytes").await.unwrap();
        let accepted = timeout(Duration::from_millis(500), origin.accept()).await;
        if scope == HttpsDeviceScope::SelectedDevices {
            let (mut upstream, _) = accepted.expect("tunnel").unwrap();
            let mut received = [0; 18];
            upstream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"client-hello-bytes");
        } else {
            assert!(
                accepted.is_err(),
                "the previous scope still inspects everyone"
            );
        }
        shutdown.cancellation.cancel();
        drop(client);
        timeout(IO_TIMEOUT, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn a_device_without_the_certificate_stops_failing_even_after_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = inspecting(HttpsDeviceScope::SelectedDevices);
    settings.https_inspect_this_computer = true;
    let (handle, port) = proxy(settings.clone(), directory.path()).await;
    for last in 2..=4 {
        let (site, site_port) = origin(last).await;
        reject_certificate(port, &site, site_port).await;
    }
    let (fresh, fresh_port) = origin(5).await;
    assert_next_connect_tunnels(port, &fresh, fresh_port).await;
    handle.stop().await;

    let (handle, port) = proxy(settings, directory.path()).await;
    let (unseen, unseen_port) = origin(6).await;
    assert_next_connect_tunnels(port, &unseen, unseen_port).await;
    let statuses = handle.context.tls_inspection.devices().statuses();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].device, "this-computer");
    handle.stop().await;
}

#[tokio::test]
async fn one_rejecting_app_leaves_inspection_of_other_sites_on() {
    let directory = tempfile::tempdir().unwrap();
    let (handle, port) = proxy(inspecting(HttpsDeviceScope::AllDevices), directory.path()).await;
    let (app, app_port) = origin(2).await;
    for _ in 0..4 {
        // Only its first connection is inspected; the next ones already use a tunnel.
        let stream = connect_through_host(port, &app, app_port).await;
        drop(stream);
    }
    reject_certificate(port, &app, app_port).await;
    assert_next_connect_tunnels(port, &app, app_port).await;
    let (other, other_port) = origin(3).await;
    let stream = connect_through_host(port, &other, other_port).await;
    assert!(timeout(Duration::from_millis(300), other.accept())
        .await
        .is_err());
    drop(stream);
    assert!(handle
        .context
        .tls_inspection
        .devices()
        .statuses()
        .is_empty());
    handle.stop().await;
}

fn trusting(handle: &ProxyHandle) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(handle.context.tls_inspection.root_certificate_der())
        .unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

#[tokio::test]
async fn moving_a_device_to_the_tunnel_closes_its_inspected_connection() {
    let directory = tempfile::tempdir().unwrap();
    let (handle, port) = proxy(inspecting(HttpsDeviceScope::AllDevices), directory.path()).await;
    let (site, site_port) = origin(2).await;
    let stream = connect_through_host(port, &site, site_port).await;
    let mut tls = trusting(&handle)
        .connect("127.0.0.2".try_into().unwrap(), stream)
        .await
        .unwrap();
    // The request proves trust; its origin is unreachable, which does not matter here.
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.2:{site_port}\r\n\r\n");
    drop(site);
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = [0; 4096];
    let count = timeout(IO_TIMEOUT, tls.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response[..count].starts_with(b"HTTP/1.1 502"));
    let devices = handle.context.tls_inspection.devices().clone();
    devices.choose(&DeviceKey::ThisComputer, true).unwrap();
    assert!(
        timeout(Duration::from_millis(300), tls.read(&mut response))
            .await
            .is_err(),
        "keeping inspection must not interrupt the connection"
    );
    devices.choose(&DeviceKey::ThisComputer, false).unwrap();
    let closed = timeout(IO_TIMEOUT, tls.read(&mut response)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    let (next, next_port) = origin(3).await;
    assert_next_connect_tunnels(port, &next, next_port).await;
    handle.stop().await;
}

/// Leaves after receiving the certificate without any explanation.
async fn walk_away(proxy_port: u16, origin: &TcpListener, origin_port: u16, reset: bool) {
    let mut stream = connect_through_host(proxy_port, origin, origin_port).await;
    let name = origin.local_addr().unwrap().ip().to_string();
    let mut client =
        rustls::ClientConnection::new(untrusting_client_config(), name.try_into().unwrap())
            .unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    stream.write_all(&hello).await.unwrap();
    let mut answer = [0; 16 * 1024];
    let count = timeout(IO_TIMEOUT, stream.read(&mut answer)).await;
    assert!(count.unwrap().unwrap() > 0);
    if reset {
        stream.set_zero_linger().unwrap();
    }
    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn a_device_that_only_closes_or_resets_connections_moves_after_six_sites() {
    for reset in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = inspecting(HttpsDeviceScope::SelectedDevices);
        settings.https_inspect_this_computer = true;
        let (handle, port) = proxy(settings, directory.path()).await;
        for last in 2..=7 {
            let devices = handle.context.tls_inspection.devices();
            assert!(devices.statuses().is_empty(), "too early at site {last}");
            let (site, site_port) = origin(last).await;
            walk_away(port, &site, site_port, reset).await;
        }
        let statuses = handle.context.tls_inspection.devices().statuses();
        assert_eq!(statuses.len(), 1, "reset: {reset}");
        assert_eq!(statuses[0].choice, crate::DeviceChoice::AutoTunnel);
        handle.stop().await;
    }
}

#[tokio::test]
async fn inspection_of_everyone_only_reports_a_device_that_rejects_the_certificate() {
    let directory = tempfile::tempdir().unwrap();
    let (handle, port) = proxy(inspecting(HttpsDeviceScope::AllDevices), directory.path()).await;
    for last in 2..=5 {
        let (site, site_port) = origin(last).await;
        reject_certificate(port, &site, site_port).await;
    }
    let devices = handle.context.tls_inspection.devices();
    let statuses = devices.statuses();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].choice, crate::DeviceChoice::Rejecting);
    assert!(!devices.should_tunnel(&DeviceKey::ThisComputer, "127.0.0.9"));
    handle.stop().await;
}

#[tokio::test]
async fn moving_a_device_to_the_tunnel_closes_its_websocket() {
    let directory = tempfile::tempdir().unwrap();
    let signed = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signed.signing_key.serialize_der());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![signed.cert.der().clone()], key.into())
            .unwrap(),
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(signed.cert.der().clone()).unwrap();
    test_tls_inspection(directory.path());
    let inspection =
        TlsInspection::for_tests(directory.path().join("websocket-ca.json"), roots).unwrap();
    let (site, site_port) = origin(1).await;
    let server = tokio::spawn(async move {
        let mut stream = acceptor
            .accept(site.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        let answer = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nhi";
        stream.write_all(answer).await.unwrap();
        // The proxy closes this side as well.
        assert!(matches!(stream.read(&mut [0; 8]).await, Ok(0) | Err(_)));
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = spawn_proxy_with_listeners(
        inspecting(HttpsDeviceScope::AllDevices),
        CacheStore::new(directory.path().join("cache")),
        Arc::new(Stats::default()),
        inspection,
        vec![listener],
        true,
    )
    .unwrap();
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let host = format!("127.0.0.1:{site_port}");
    stream
        .write_all(format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_headers(&mut stream).await.starts_with("HTTP/1.1 200"));
    let mut tls = trusting(&handle)
        .connect("127.0.0.1".try_into().unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(format!("GET /socket HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\nhi") {
        let byte = timeout(IO_TIMEOUT, tls.read_u8()).await.unwrap().unwrap();
        answer.push(byte);
    }
    assert!(answer.starts_with(b"HTTP/1.1 101"));
    let mut buffer = [0; 8];
    let quiet = timeout(Duration::from_millis(300), tls.read(&mut buffer)).await;
    assert!(quiet.is_err(), "open until the decision");
    let devices = handle.context.tls_inspection.devices();
    devices.choose(&DeviceKey::ThisComputer, false).unwrap();
    let closed = timeout(IO_TIMEOUT, tls.read(&mut buffer)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    timeout(IO_TIMEOUT, server).await.unwrap().unwrap();
    handle.stop().await;
}

#[tokio::test]
async fn a_name_mismatch_falls_back_to_a_tunnel_instead_of_failing_forever() {
    let directory = tempfile::tempdir().unwrap();
    let (handle, port) = proxy(inspecting(HttpsDeviceScope::AllDevices), directory.path()).await;
    let (site, site_port) = origin(2).await;
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(AcceptAnyName));
    let stream = connect_through_host(port, &site, site_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let outer = "outer-name.example".try_into().unwrap();
    if let Ok(tls) = connector.connect(outer, stream).await {
        let (mut raw, _) = tls.into_inner();
        wait_for_close(&mut raw).await;
    }
    assert_next_connect_tunnels(port, &site, site_port).await;
    assert!(handle
        .context
        .tls_inspection
        .devices()
        .statuses()
        .is_empty());
    handle.stop().await;
}

/// Test client only: stands in for encrypted SNI, whose visible name differs.
#[derive(Debug)]
struct AcceptAnyName;
impl rustls::client::danger::ServerCertVerifier for AcceptAnyName {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
