# Připojení zařízení a certifikát pomocí QR

## Bez certifikátu (výchozí stav)

Ve výchozím stavu HomeProxy HTTPS nekontroluje a **na žádné zařízení se nic neinstaluje**. Stačí v něm nastavit adresu a port proxy, případně přihlášení. Blokování reklam a domén, limity rychlosti i dat, časová pravidla a přehled provozu fungují i u HTTPS. Bez kontroly se z HTTPS webů nic neukládá do cache, obrázky se nezmenšují a tyto weby nejdou otevřít v offline režimu. U zablokovaného HTTPS webu ukáže prohlížeč jen obecnou chybu spojení.

Průvodce v tomto stavu píše „Certifikát není potřeba“ a QR kód nenabízí. Zbytek tohoto návodu platí jen pro volitelnou kontrolu HTTPS.

## S kontrolou HTTPS

### Výběr zařízení

V Nastavení → Režim HTTPS zapněte kontrolu a vyberte „Jen na vybraných zařízeních“. Pak zaškrtněte profily zařízení nebo „Tento počítač“. Certifikát potřebují jen ony.

- HomeProxy pozná zařízení podle jména a klíče z jeho profilu. Zadejte je v nastavení proxy na daném zařízení místo společného domácího klíče. Přihlašování zařízení v síti musí být zapnuté.
- IP adresa sama nestačí, protože ji router může přidělit jinému zařízení. Zařízení se společným klíčem, bez přihlášení nebo s cizím přihlášením používá tunel.
- „Tento počítač“ znamená aplikace, které používají proxy na adrese 127.0.0.1. Na počítači s více uživateli to platí pro všechny.
- Volba „Na všech zařízeních“ odpovídá chování starších verzí. Po aktualizaci zůstane tomu, kdo měl kontrolu zapnutou.

### Zařízení bez certifikátu

Když zařízení certifikát HomeProxy odmítne, spojení selže a daný web se na šest hodin přepne na tunel. Opakované odmítání znamená během hodiny tři různé weby, nebo šest webů, pokud zařízení spojení jen zavře bez vysvětlení.

- **Jen na vybraných zařízeních:** HomeProxy takové zařízení celé natrvalo přepne na tunel a přežije to i restart. Neudělá to, když zařízení za posledních 30 dní načetlo kontrolovanou stránku nebo když jste o něm už rozhodli.
- **Na všech zařízeních**, tedy i po aktualizaci z 1.3.0: HomeProxy samo nikoho nepřepne. Zařízení s profilem, které necháte v tunelu, musí používat jméno a klíč z tohoto profilu. Se společnými údaji nebo při vypnutém přihlašování ho HomeProxy nepozná a jeho HTTPS může kontrolovat.

Zařízení, které certifikát opakovaně odmítá a nepřepnulo se, ukáže Nastavení → Režim HTTPS na 24 hodin, nejdéle do restartu. Můžete ho přepnout na tunel, nebo kontrolu nechat. Stejně tam vidíte přepnutá zařízení a kontrolu jim jde znovu zapnout; potom už je HomeProxy samo nepřepne.

Jedna aplikace s pevně daným certifikátem se většinou připojuje k jednomu webu, takže k přepnutí nestačí. Několik takových aplikací na novém zařízení ale stačit může. Ukládá se jen zařízení a čas, ne navštívené weby.

### Certifikát přes QR

QR vede na místní průvodce na vybrané LAN adrese a portu proxy. Telefon musí být na stejné důvěryhodné síti; pro otevření průvodce zatím nepotřebuje nastavenou proxy. Hlavní návody jsou Android a Windows, další volby zahrnují Apple a ostatní zařízení.

### Datová cesta a hranice důvěry

- Průvodce, DER certifikát a root-only Apple profil jsou veřejné read-only odpovědi na existujícím vybraném LAN listeneru. Neobsahují heslo, soukromý klíč, správu zařízení ani celý stav služby. Zachovávají omezení peerů, počet spojení a zákaz zařízení.
- V HTTP URL je pouze místní adresa, port, jazyk a SHA-256 připravené veřejné CA. Otisk brání nechtěnému použití starého QR po změně CA; neověřuje samotnou HTTP stránku proti aktivnímu útočníkovi.
- Původ certifikátu je nutné ověřit porovnáním SHA-256 skutečně staženého/importovaného DER certifikátu v důvěryhodném systémovém nástroji s otiskem na počítači s HomeProxy. Text na HTTP stránce není důkaz. Alternativou je důvěryhodný přenos veřejného certifikátu z tohoto počítače.
- Instalace certifikátu, potvrzení systémové důvěry a nastavení ruční proxy jsou oddělené kroky. Návštěva průvodce ani stažení nic z toho automaticky nepotvrdí. Některé aplikace vlastní CA nepřijímají.
- Stávající autentizace proxy a původní chráněné stažení přes homeproxy.test zůstávají oddělené od těchto tří lokálních veřejných odpovědí.

### Ověření změny

Kontroly zahrnují Host/URI/metody/query, zákaz zařízení, vypnutou LAN a chybějící CA, starý QR, totožné DER bajty ve všech exportech, zachování 407 pro běžnou proxy, dekódování QR nezávislým dekodérem a skutečné stažení bez předchozí konfigurace proxy. Mobilní rozměry prohlížeče samy nepotvrzují instalaci certifikátu na fyzickém telefonu.

### Závislosti a návody

QR vzniká lokálně pomocí [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator), verze 2.0.4, MIT, bez runtime závislostí a bez instalačních skriptů. Žádná služba pro generování QR nedostává adresu ani údaje zařízení.

- [Android: postup testu instalace CA v AOSP](https://android.googlesource.com/platform/cts/%2B/35dfb1c0b8d%5E%21/) — v nastavení instalace certifikátu vybrat typ CA; názvy nabídek závisí na výrobci a verzi.
- [Android: důvěra aplikací v uživatelské CA](https://developer.android.com/privacy-and-security/security-config) — aplikace mohou používat vlastní pravidla důvěry.
- [Apple: ruční potvrzení SSL/TLS důvěry](https://support.apple.com/en-us/102390).
- [Apple: jediný root certificate payload](https://developer.apple.com/documentation/devicemanagement/certificateroot).
- [Windows: certutil a SHA-256 souboru](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil).
