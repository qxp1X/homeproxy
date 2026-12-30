# HomeProxy

**Klidná domácí proxy pro celou domácnost.** HomeProxy běží na jednom počítači doma a telefony, notebooky i televize ze stejné sítě přes něj chodí na internet. Blokuje reklamy, ukládá vhodný veřejný obsah a umí zmenšit obrázky, takže domácnost spotřebuje méně dat. Vidíte, co které zařízení dělá, a můžete ho omezit nebo zablokovat.

HomeProxy je zdarma a s otevřeným zdrojovým kódem. Celý zdrojový kód je na <https://github.com/qxp1X/homeproxy>. Na vývoji HomeProxy se podílí AI: Grok Bot, orchestrátor T3 a programovací agenti.

[English](README.md) · [Web](https://homeproxy.thetasigma.io) · [Změny](CHANGELOG.md)

## Stažení

| Systém | Ke stažení |
|---|---|
| Windows 10/11 (x64) | [HomeProxy-Setup-x64.exe](https://github.com/qxp1X/homeproxy/releases/latest/download/HomeProxy-Setup-x64.exe) |
| Ubuntu 22.04 a novější (amd64) | [HomeProxy-Ubuntu-amd64.tar.gz](https://github.com/qxp1X/homeproxy/releases/latest/download/HomeProxy-Ubuntu-amd64.tar.gz) |

Všechny soubory a kontrolní součty SHA-256 najdete u [posledního vydání](https://github.com/qxp1X/homeproxy/releases/latest).

**Windows:** spusťte instalátor. Zatím není digitálně podepsaný, takže SmartScreen může ukázat *Systém Windows ochránil váš počítač*. Pokud jste soubor stáhli z odkazu výše, zvolte **Další informace → Přesto spustit**.

**Ubuntu:** rozbalte archiv, v terminálu spusťte instalátor a pak se odhlaste a znovu přihlaste:

```sh
tar -xzf HomeProxy-Ubuntu-amd64.tar.gz
cd HomeProxy-Ubuntu-amd64
./install.sh
```

Instalátor ověří kontrolní součty a nainstaluje dva balíčky: systémovou službu `homeproxy` a aplikaci `homeproxy-desktop`. Služba běží dál i po zavření okna.

**Aktualizace z 1.3.0:** nainstalujte novou verzi přes stávající, nastavení zůstane. Máte-li zapnutou kontrolu HTTPS, zůstane na všech zařízeních, dokud si nevyberete jinak. Před aktualizací si přečtěte [změny](CHANGELOG.md).

## Připojení zařízení

Otevřete HomeProxy, zapněte proxy pro domácí síť a projděte průvodce **Jak začít**. Ukáže adresu, port, jméno a přístupový klíč, které zadáte v nastavení proxy (na telefonu a televizi u Wi-Fi). **Certifikát se na žádné zařízení instalovat nemusí.** Chce ho jen volitelná kontrola HTTPS; když ji zapnete, průvodce přidá QR kód k certifikátu. Přihlášení je ve výchozím stavu povinné a kterékoli zařízení můžete v aplikaci zablokovat.

Počítač s HomeProxy musí zůstat zapnutý a nesmí usnout. Na videu se neušetří a stránky, kde jste přihlášení (třeba internetové bankovnictví), cookies ani jiný soukromý obsah se nikdy neukládají.

## Co umí

- **Blokování reklam** ve třech úrovních: Vypnuto, Mírné, Přísné.
- **Veřejná cache** pro obsah, který je bezpečné sdílet (2, 8 nebo 20 GB); soukromé, přihlášené a `no-store` odpovědi se neukládají.
- **Zmenšování obrázků** pro úsporu mobilních nebo měřených dat.
- **Přehled provozu** s dnešní úsporou a aktivitou jednotlivých zařízení.
- **Pravidla pro zařízení**: zablokování, datové limity a časová pravidla.
- **Volitelná kontrola HTTPS** jen pro zařízení a weby, které vyberete, pro úsporu dat i na šifrovaných webech. Ve výchozím stavu je vypnutá a blokování, limity i přehled provozu fungují bez ní. Na každém kontrolovaném zařízení chce certifikát HomeProxy; chatovací aplikace, hovory a YouTube jdou vždy šifrovaným tunelem a další weby, třeba banku, přidáte mezi výjimky.
- **Příprava offline** vybraných veřejných stránek a souborů.
- **Diagnostika a automatická obnova** bez terminálu.

HomeProxy nemá telemetrii, účet ani cloudovou službu. Používá DNS vašeho systému, pokud si v Nastavení nezvolíte šifrované DNS od Cloudflare. Volitelný DNS filtr pro místní síť je ve výchozím stavu vypnutý; když ho zapnete, posílá dotazy nešifrovaně na nastavený DNS server, ve výchozím stavu `1.1.1.1:53` (Cloudflare).

## Dokumentace

- [Služba a příkazová řádka na Ubuntu](docs/ubuntu-server.md) (anglicky)
- [Připojení zařízení pomocí QR](docs/device-certificate-setup.md)
- [HTTPS cache a offline režim](docs/https-offline.md)
- [Cache a úspory obrázků](docs/cache-and-images.md)
- [Limity cache a rozsah protokolů](docs/cache-controls.md)
- [Dlouhodobý provoz a obnova spojení](docs/connection-resilience.md)
- [Diagnostika a automatická obnova](docs/diagnostics-and-recovery.md)
- [Vydávání verzí](docs/releasing.md) (anglicky)

## Sestavení ze zdrojů

Postup je v [anglickém README](README.md#build-from-source) a v [CONTRIBUTING.md](CONTRIBUTING.md).

## Podpora projektu

HomeProxy je zdarma. Pokud vám šetří data nebo nervy, můžete jeho vývoj podpořit: viz [web](https://homeproxy.thetasigma.io/cs/#podpora).

## Bezpečnost a licence

Zranitelnosti prosím hlaste neveřejně podle [SECURITY.md](SECURITY.md). Od verze 1.4.0 je HomeProxy pod licencí [Apache License 2.0](LICENSE), viz také [NOTICE](NOTICE) a [licence třetích stran](THIRD-PARTY-LICENSES.txt). Verze 1.3.0 zůstává pod GPL-3.0-or-later.
