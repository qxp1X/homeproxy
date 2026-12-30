#!/usr/bin/env python3
"""Per-device HTTPS inspection with the real daemon, CLI, TLS and sign-in.

Several device addresses, public-looking origins and an optional real older release run
in a private user, mount and network namespace. Nothing on the host is changed and no
root is needed. Requires unshare, iproute2 and openssl.

  scripts/test-linux-device-inspection.py --binaries-dir target/debug \\
      [--previous-dir DIR_WITH_1.3.0_homeproxyd_AND_homeproxy] [--report result.json]
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SERVER, PORT, SOCKS = "192.168.77.1", 17891, 17892
PHONE_IP, TV_IP, LAPTOP_IP, NEW_IP = (f"192.168.77.{last}" for last in (21, 22, 23, 24))
ORIGIN = "93.184.216.12"
SITES = [f"www.site{index}-qa.com" for index in range(1, 25)]
BLOCKED = "ads.doubleclick.net"
BODY = b"x" * (1536 * 1024)
AS_USER = ["unshare", "--user", "--map-user=1000", "--map-group=1000"]


def documented_choice(profile):
    """The command from the server guide, exactly as an owner copies it."""
    guide = (Path(__file__).parents[1] / "docs/ubuntu-server.md").read_text()
    [example] = [line for line in guide.splitlines() if line.startswith("{") and "PROFILE_ID" in line]
    return json.loads(example.replace("PROFILE_ID", profile))


def headers(stream):
    data = b""
    while not data.endswith(b"\r\n\r\n"):
        chunk = stream.recv(1)
        if not chunk:
            raise ConnectionError("closed before headers")
        data += chunk
    return data.decode("latin1")


def digest(challenge, method, uri, user, password):
    nonce = re.search(r'nonce="([^"]+)"', challenge).group(1)
    md5 = lambda value: hashlib.md5(value.encode()).hexdigest()
    answer = md5(f"{md5(f'{user}:HomeProxy:{password}')}:{nonce}:00000001:qa:auth:{md5(f'{method}:{uri}')}")
    return (f'Proxy-Authorization: Digest username="{user}", realm="HomeProxy", nonce="{nonce}", uri="{uri}", '
            f'response="{answer}", algorithm=MD5, qop=auth, nc=00000001, cnonce="qa"\r\n')


class Device:
    """One client: an address, a sign-in and the certificates it trusts."""

    def __init__(self, ip, login, *roots):
        self.ip, self.login = ip, login
        self.context = ssl.create_default_context()
        for root in roots:
            self.context.load_verify_locations(root)

    def dial(self, port=PORT):
        stream = socket.socket()
        stream.settimeout(20)
        if self.ip:
            stream.bind((self.ip, 0))
        stream.connect((SERVER if self.ip else "127.0.0.1", port))
        return stream

    def connect(self, target):
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        stream = self.dial()
        stream.sendall(f"{request}\r\n".encode())
        head = headers(stream)
        if " 407 " in head.split("\r\n")[0] and self.login and "igest" in head:
            stream.close()
            stream = self.dial()
            stream.sendall(f"{request}{digest(head, 'CONNECT', target, *self.login)}\r\n".encode())
            head = headers(stream)
        return stream, int(head.split(" ", 2)[1])

    def visit(self, host, path="/"):
        """Returns who issued the certificate the device saw, or why it failed."""
        stream, status = self.connect(f"{host}:443")
        with stream:
            if status != 200:
                return status
            try:
                with self.context.wrap_socket(stream, server_hostname=host) as secure:
                    issuer = dict(pair[0] for pair in secure.getpeercert()["issuer"])["commonName"]
                    secure.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    body = b""
                    while chunk := secure.recv(65536):
                        body += chunk
                    assert b" 200 " in body.split(b"\r\n", 1)[0], body[:200]
                    assert path != "/large" or len(body) > len(BODY), "transfer was cut"
            except ssl.SSLCertVerificationError:
                return "rejected"
        return "tunnel" if issuer == "Origin QA" else "inspected"

    def socks(self, host):
        user, password = self.login
        with self.dial(SOCKS) as stream:
            stream.sendall(b"\x05\x01\x02")
            assert stream.recv(2) == b"\x05\x02"
            stream.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(password)]) + password.encode())
            assert stream.recv(2) == b"\x01\x00"
            stream.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + (443).to_bytes(2, "big"))
            reply = stream.recv(10)
            assert reply[1] == 0, reply
            with self.context.wrap_socket(stream, server_hostname=host) as secure:
                return dict(pair[0] for pair in secure.getpeercert()["issuer"])["commonName"]


class Origin(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as stream:
                body = BODY if "/large" in headers(stream).split("\r\n")[0] else b"ok"
                stream.sendall(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Type: text/plain\r\n"
                               b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        except OSError:
            pass


class Service:
    def __init__(self, binaries, root, name):
        self.binaries, self.root, self.name = binaries, root, name
        self.state = root / name
        self.socket = root / f"{name}-run/control.sock"
        self.process = None

    def boot(self, binaries=None):
        self.active = binaries or self.binaries
        # homeproxyd refuses root, so it sees an ordinary user inside a nested namespace.
        self.process = subprocess.Popen(
            [*AS_USER, str(self.active / "homeproxyd"), "--foreground", "--state-dir", str(self.state),
             "--cache-dir", str(self.root / f"{self.name}-cache"), "--socket", str(self.socket)],
            env={**os.environ, "SSL_CERT_FILE": str(self.root / "origin-ca.pem")},
            stdout=(self.root / f"{self.name}.log").open("ab"), stderr=subprocess.STDOUT)
        for _ in range(200):
            if self.process.poll() is not None:
                raise AssertionError((self.root / f"{self.name}.log").read_text())
            if self.socket.exists() and self.cli("status", check=False).get("ok"):
                return self
            time.sleep(.05)
        raise AssertionError("daemon did not start")

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        assert self.process.wait(timeout=15) == 0

    def cli(self, *arguments, stdin=None, check=True):
        done = subprocess.run([*AS_USER, str(self.active / "homeproxy"), "--json", "--socket", str(self.socket), *arguments],
                              input=stdin, text=True, capture_output=True, timeout=30)
        value = json.loads(done.stdout or "{}")
        if not check:
            return value
        assert value.get("ok"), (arguments, value, done.stderr)
        return value["result"]

    def apply(self, **patch):
        self.cli("config", "apply", "--stdin", stdin=json.dumps(patch))

    def settings(self):
        return json.loads((self.state / "settings.json").read_text())


def inside(args):
    results = []

    def check(label, actual, expected):
        assert actual == expected, f"{label}: {actual!r}, expected {expected!r}"
        results.append(label)
        print("PASS", label, flush=True)

    def run(*command):
        subprocess.run(command, check=True, capture_output=True)

    run("ip", "link", "set", "lo", "up")
    run("ip", "address", "add", f"{ORIGIN}/32", "dev", "lo")
    run("ip", "link", "add", "hpqa0", "type", "dummy")
    for ip in (SERVER, PHONE_IP, TV_IP, LAPTOP_IP, NEW_IP):
        run("ip", "address", "add", f"{ip}/24", "dev", "hpqa0")
    run("ip", "link", "set", "hpqa0", "up")
    services = []
    with tempfile.TemporaryDirectory(prefix="homeproxy-devices-") as temporary:
        root = Path(temporary)
        names = [*SITES, BLOCKED]
        hosts = root / "hosts"
        hosts.write_text("127.0.0.1 localhost\n" + "".join(f"{ORIGIN} {host}\n" for host in names))
        run("mount", "--bind", str(hosts), "/etc/hosts")
        origin_ca, ca_key = root / "origin-ca.pem", root / "ca.key"
        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
        run("openssl", "req", "-x509", *key, "-subj", "/CN=Origin QA", "-addext", "keyUsage=critical,keyCertSign", "-keyout", str(ca_key), "-out", str(origin_ca))
        run("openssl", "req", "-x509", *key, "-subj", "/CN=origin", "-CA", str(origin_ca), "-CAkey", str(ca_key),
            "-addext", "subjectAltName=" + ",".join(f"DNS:{host}" for host in names),
            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", str(root / "leaf.key"), "-out", str(root / "leaf.pem"))
        origin = Origin((ORIGIN, 443), Handler)
        origin.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        origin.tls.load_cert_chain(root / "leaf.pem", root / "leaf.key")
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        sites = iter(SITES)
        common = SITES[0]
        profiles = [{"id": name, "name": name, "username": f"{name}-user", "password": f"{name}-0123456789abcdef", "ips": [ip],
                     "uploadBytesPerSecond": 0, "downloadBytesPerSecond": 0, "dailyQuotaMib": 0, "monthlyQuotaMib": 0,
                     "warningPercent": 80, "allowDomains": [], "blockDomains": [], "noCacheDomains": [], "schedules": []}
                    for name, ip in (("phone", PHONE_IP), ("tv", TV_IP))]
        network = {"lanEnabled": True, "listenIp": SERVER, "listenIps": [SERVER], "proxyPort": PORT, "socks5Port": SOCKS,
                   "socks5Enabled": True, "deviceProfiles": profiles, "adblockMode": "mild"}
        inspect = {"httpsMode": "inspect", "httpsInspectionScope": "allSupportedHosts", "httpsClientTrustAcknowledged": True}

        def prepare(service):
            service.apply(**network)
            service.cli("tls", "prepare")
            pem = root / f"{service.name}-ca.pem"
            pem.write_text(service.cli("tls", "export")["certificate"])
            service.cli("start")
            shown = service.cli("credentials", "show")
            return pem, (shown["username"], shown["password"])

        def visit(host, *devices):
            return [device.visit(host) for device in devices]

        def fresh(count, device):
            return [device.visit(next(sites)) for _ in range(count)]

        phone_login, tv_login = ("phone-user", "phone-0123456789abcdef"), ("tv-user", "tv-0123456789abcdef")
        try:
            # 1. A new installation needs no certificate anywhere.
            service = Service(args.binaries_dir, root, "fresh")
            services.append(service)
            service.boot()
            settings = service.cli("status")["settings"]
            check("new installation starts with a tunnel and nobody selected",
                  [settings[name] for name in ("httpsMode", "httpsDeviceScope", "httpsInspectProfiles", "httpsInspectThisComputer")],
                  ["tunnel", "selectedDevices", [], False])
            ca, shared = prepare(service)
            phone, tv = Device(PHONE_IP, phone_login, origin_ca, ca), Device(TV_IP, tv_login, origin_ca)
            guest, computer = Device(LAPTOP_IP, shared, origin_ca), Device(None, None, origin_ca)
            everyone = (phone, tv, guest, computer)
            check("without inspection every device opens HTTPS on the first attempt", visit(common, *everyone), ["tunnel"] * 4)

            # 2. Inspection only for the chosen profile.
            service.apply(**inspect)
            check("inspection without a chosen device changes nobody", visit(common, *everyone), ["tunnel"] * 4)
            service.apply(httpsInspectProfiles=["phone"])
            check("only the chosen profile is inspected on the same site", visit(common, *everyone), ["inspected"] + ["tunnel"] * 3)
            check("a new address keeps the choice of a signed-in device",
                  visit(common, Device(NEW_IP, phone_login, origin_ca, ca)), ["inspected"])
            check("another device on the address of the chosen profile stays in the tunnel",
                  visit(common, Device(PHONE_IP, shared, origin_ca), Device(PHONE_IP, tv_login, origin_ca)), ["tunnel"] * 2)
            service.apply(httpsInspectThisComputer=True)
            check("this computer can be chosen separately", visit(common, Device(None, None, origin_ca, ca), guest), ["inspected", "tunnel"])
            service.apply(httpsInspectThisComputer=False)

            # 3. Tunnels keep limits, blocking, sign-in and the open-proxy guards.
            check("blocked domains fail in the tunnel and under inspection", visit(BLOCKED, tv, phone), [403, 403])
            check("a wrong key or no sign-in is refused",
                  visit(common, Device(TV_IP, ("tv-user", "wrong-0123456789abcdef"), origin_ca), Device(TV_IP, None, origin_ca)), [407, 407])
            check("private and unusual destinations are refused",
                  [tv.connect(target)[1] for target in (f"{SERVER}:443", "127.0.0.1:443", f"{ORIGIN}:22")], [403] * 3)
            check("SOCKS5 for TV apps passes the original certificate", tv.socks(common), "Origin QA")
            before = service.cli("status")["stats"]["downloadBytes"]
            tv.visit(common, "/large")
            check("tunnelled bytes are counted", service.cli("status")["stats"]["downloadBytes"] - before > len(BODY), True)
            limited = json.loads(json.dumps(profiles))
            limited[1]["downloadBytesPerSecond"] = 512 * 1024
            service.apply(deviceProfiles=limited)
            started = time.monotonic()
            tv.visit(common, "/large")
            check("a speed limit applies in the tunnel", time.monotonic() - started > 1.5, True)
            limited[1].update(downloadBytesPerSecond=0, dailyQuotaMib=1)
            service.apply(deviceProfiles=limited)
            try:
                used_up = tv.visit(common)
            except ConnectionError:
                used_up = "closed"
            check("a used up data limit stops the tunnel", used_up, "closed")
            check("and leaves other devices alone", phone.visit(common), "inspected")
            limited[1].update(dailyQuotaMib=0, blockDomains=[common])
            service.apply(deviceProfiles=limited)
            check("rules of one profile apply in its tunnel", visit(common, tv, phone, guest), [403, "inspected", "tunnel"])
            service.apply(deviceProfiles=profiles)
            check("the choice survived every settings change", visit(common, phone, tv), ["inspected", "tunnel"])

            # 4. A chosen device without the certificate stops failing by itself, for good.
            service.apply(httpsInspectProfiles=["phone", "tv"])
            check("a chosen device without the certificate fails first", fresh(3, tv), ["rejected"] * 3)
            time.sleep(.3)
            check("after three sites the whole device uses a tunnel", fresh(2, tv), ["tunnel"] * 2)
            overview = service.cli("devices", "inspection")["devices"]
            check("the owner sees which device was moved", [(entry["device"], entry["choice"]) for entry in overview], [("profile:tv", "autoTunnel")])
            saved = (service.state / "https-device-status-v1.json").read_text()
            check("visited sites are not stored", [host for host in SITES if host.removeprefix("www.") in saved], [])
            service.stop()
            service.boot()
            check("a restart does not make the device fail again", fresh(1, tv) + fresh(1, phone), ["tunnel", "inspected"])
            check("apps that refuse the certificate fail on a working device", fresh(4, Device(PHONE_IP, phone_login, origin_ca)), ["rejected"] * 4)
            time.sleep(.3)
            check("they never switch the device that uses inspection", fresh(1, phone), ["inspected"])
            service.cli("devices", "inspect", "profile:tv")
            check("the owner can turn inspection back on without a restart", fresh(1, tv), ["rejected"])
            service.cli("devices", "tunnel", "profile:phone")
            check("and move a device to the tunnel at once", phone.visit(common), "tunnel")
            check("inspecting a device nobody selected is refused, not confirmed",
                  [service.cli("devices", "inspect", name, check=False)["ok"] for name in ("this-computer", f"ip:{LAPTOP_IP}")], [False] * 2)
            check("an unknown device is refused", service.cli("devices", "tunnel", "profile:nobody", check=False)["ok"], False)
            service.stop()

            if args.previous_dir:
                previous(args.previous_dir.resolve(), args, root, services, check, prepare, visit, inspect, phone_login, origin_ca, common)
        finally:
            for service in services:
                if service.process and service.process.poll() is None:
                    service.process.kill()
                log = root / f"{service.name}.log"
                if args.report and log.exists():
                    args.report.with_name(f"{args.report.stem}-{service.name}.log").write_bytes(log.read_bytes())
    if args.report:
        args.report.write_text(json.dumps({"passed": results}, indent=1) + "\n")
    print(f"{len(results)} checks passed")


def previous(old, args, root, services, check, prepare, visit, inspect, phone_login, origin_ca, common):
    """Update from a real older release, return to it and come back."""
    service = Service(args.binaries_dir, root, "update")
    services.append(service)
    service.boot(old)
    version = service.cli("status")["serviceVersion"]
    ca, shared = prepare(service)
    service.apply(**inspect)
    phone, guest = Device(PHONE_IP, phone_login, origin_ca, ca), Device(LAPTOP_IP, shared, origin_ca, ca)
    check(f"{version} inspects everyone", visit(common, phone, guest), ["inspected"] * 2)
    service.stop()
    names = ("settings.json", "https-inspection-authority-v1.json")
    before = [(service.state / name).read_bytes() for name in names]
    service.boot()
    check("the update rewrites no settings, key or profile", [(service.state / name).read_bytes() for name in names] == before, True)
    # Apps in the background come first, before anybody opens a browser.
    apps = Device(PHONE_IP, phone_login, origin_ca)
    check("apps on the updated phone refuse the certificate", [apps.visit(host) for host in SITES[8:12]], ["rejected"] * 4)
    time.sleep(.3)
    check("its browser is still inspected", phone.visit(SITES[12]), "inspected")
    check("the owner only sees the phone and decides",
          [(entry["device"], entry["choice"]) for entry in service.cli("devices", "inspection")["devices"]], [("profile:phone", "rejecting")])
    check("the update keeps inspection of everyone", visit(common, phone, guest), ["inspected"] * 2)
    check("and says so", service.cli("devices", "inspection")["httpsDeviceScope"], "allDevices")
    service.stop()
    service.boot(old)
    check(f"returning to {version} without a change still inspects everyone",
          [service.cli("status")["running"], *visit(common, phone, guest)], [True, "inspected", "inspected"])
    service.stop()

    service.boot()
    service.cli("devices", "tunnel", f"ip:{LAPTOP_IP}")
    check("the owner excludes one device from inspection of everyone", visit(common, phone, guest), ["inspected", "tunnel"])
    service.stop()
    service.boot(old)
    check(f"{version} then uses a tunnel instead of ignoring the exception",
          [service.cli("status")["running"], *visit(common, phone, guest)], [True, "tunnel", "tunnel"])
    service.stop()
    service.boot()
    check("coming back keeps inspection and the exception", visit(common, phone, guest), ["inspected", "tunnel"])
    service.cli("devices", "tunnel", "profile:phone")
    shared_phone = Device(PHONE_IP, shared, origin_ca, ca)
    check("a profile is excepted only with its own sign-in, as the window and the guide say",
          visit(common, phone, shared_phone), ["tunnel", "inspected"])
    service.stop()
    status = service.state / "https-device-status-v1.json"
    status.rename(status.with_suffix(".removed"))
    service.boot()
    check("removed decisions mean tunnels and are reported",
          [phone.visit(common), service.cli("devices", "inspection")["devices"][0]["choice"]], ["tunnel", "undecided"])
    service.cli("devices", "inspect", "all-devices")
    check("until the owner confirms", visit(common, phone), ["inspected"])

    service.apply(httpsInspectThisComputer=True)
    service.apply(**documented_choice("phone"))
    check("the documented command narrows inspection of everyone to one profile",
          visit(common, phone, Device(TV_IP, ("tv-user", "tv-0123456789abcdef"), origin_ca), Device(None, None, origin_ca)),
          ["inspected", "tunnel", "tunnel"])
    bare = Device(LAPTOP_IP, shared, origin_ca)
    check("after choosing devices the others need no certificate", visit(common, phone, bare), ["inspected", "tunnel"])
    chosen = service.settings()
    service.stop()
    service.boot(old)
    status = service.cli("status")
    check(f"{version} starts with settings saved by the new version",
          [status["running"], status["lastError"], service.cli("doctor")["health"]], [True, None, "ok"])
    check("keys, profiles and limits survive the return", service.settings(), chosen)
    check(f"{version} then uses a tunnel for everyone", visit(common, phone, bare), ["tunnel"] * 2)
    service.apply(cacheLimitGib=9)
    service.stop()
    service.boot()
    check("coming back restores the choice and keeps later changes",
          [*visit(common, phone, bare), service.settings()["cacheLimitGib"]], ["inspected", "tunnel", 9])
    service.stop()

    status = service.state / "https-device-status-v1.json"
    incomplete = {"version": 1, "undecided": False, "devices": {"profile:phone": {"changedAt": 5, "trustedAt": 0}}}
    for name, content in (("unreadable", "{"), ("incomplete", json.dumps(incomplete))):
        status.write_text(content)
        service.boot()
        check(f"{name} decisions about devices mean tunnels", visit(common, phone), ["tunnel"])
        service.cli("devices", "inspect", "all-devices")
        check(f"{name} until the owner turns inspection back on", visit(common, phone, bare), ["inspected", "tunnel"])
        service.stop()

    (service.state / "https-inspection-devices-v1.json").write_text("{")
    service.boot()
    check("an unreadable choice leaves the proxy running with tunnels",
          [phone.visit(common), service.cli("devices", "inspection")["selectionLost"]], ["tunnel", True])
    service.cli("stop")
    service.cli("start")
    check("Stop and Start do not hide the lost choice", service.cli("devices", "inspection")["selectionLost"], True)
    service.apply(**documented_choice("phone"))
    check("choosing again ends it", [phone.visit(common), service.cli("devices", "inspection")["selectionLost"]], ["inspected", False])
    service.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binaries-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--previous-dir", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.binaries_dir = args.binaries_dir.resolve()
    assert (args.binaries_dir / "homeproxyd").is_file(), "build homeproxyd and homeproxy first"
    if args.inside:
        inside(args)
        return
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", sys.executable, __file__, "--inside", *sys.argv[1:]]
    raise SystemExit(subprocess.run(command).returncode)


if __name__ == "__main__":
    main()
