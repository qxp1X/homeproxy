# Diagnostika a automatická obnova

V aplikaci otevřete **Domov → Diagnostika a obnova → Exportovat diagnostiku**.
Aplikace uloží soubor `HomeProxy-diagnostika-….json` do **Stažených** a ukáže jeho
cestu. Tento soubor pošlete při hlášení problému. Terminál není potřeba.
Export zahrnuje současný stav a zachované automatické incidenty, takže jej lze
vytvořit i po samoobnově. Nic se automaticky neodesílá.

Report obsahuje domácí IP adresy, provozní čítače, počty a stáří spojení a výsledky
místních kontrol. Neobsahuje hesla, uživatelská jména, historii navštívených stránek,
obsah požadavků, privátní klíče ani certifikáty. Při nedostupné službě desktop uloží
výslovně označený částečný report. Ten nenahrazuje diagnostiku běžící služby.

## Co se kontroluje a obnovuje

Kontrola běží ve službě také při zavřeném okně. Každých 15 sekund ověřuje skutečnou
krátkou HTTP odpověď na místním listeneru. Po spuštění či změně konfigurace čeká
nejméně 30 sekund. **Tato kontrola nepotvrzuje dostupnost internetu, DNS, jednotlivých
webů ani připojení TV po síti.** Neukládá ani neodesílá provoz na veřejný kontrolní web.

Po třech po sobě jdoucích selháních se zachová incident. Obnova je povolená pouze
při souhlasných údajích o stále stejné proxy: volná kapacita a opakovaně neodpovídající
místní listener, nebo celkově zaplněná kapacita s opakovaně prokázanými příliš starými
nečinnými spojeními. Samotných 256 aktivních spojení, limit jednoho zařízení,
nedostupný poskytovatel internetu, kvóta či ruční zastavení nejsou příkazem k obnově.
Obsazené diagnostické zámky se označí jako nedostupné a nepovažují se za důkaz poruchy.

Obnovuje se runtime proxy uvnitř stejného daemonu. Uložené zapnutí, hesla, cache,
historie a kvóty se zachovávají. Ruční **Zastavit**, změna konfigurace a ukončení služby
zneplatní předchozí výsledky sond. Automatiku lze vypnout přepínačem v panelu a uložením
nastavení. Po obnově se znovu ověří místní odpověď.

Ochrana před smyčkou dovoluje nejvýše tři automatické pokusy za hodinu, s odstupem
nejméně deset minut. Rozpočet se ukládá i přes restart služby. Pokud se obnova nepodaří,
automatika se pozastaví; úspěšné ruční Spustit nebo uložení opraveného nastavení
dovolí nový dohled, ale nemaže časový rozpočet. Neúspěšný ruční zásah pozastavení neruší.
Pokud se nepodaří potvrdit bezpečné uložení incidentu nebo rozpočtu, zachová se
paměťová diagnostika a automatický restart se neprovede.
Zamrznutí celého procesu nebo jeho async runtime tímto vnitřním dohledem řešeno není.

## Dlouhý běh a kvóty — od 1.2.7

Chyba zápisu historie provozu, například při plném disku, už neblokuje kvótované
profily až do restartu služby. Profily s kvótou zůstanou do úspěšného uložení
zablokované (fail-closed), ale minutová údržba zápis zkouší znovu a po uvolnění
místa se historie i kvóty obnoví samy. Chyby načtení, formátu nebo kapacity historie
zůstávají blokující do zásahu správce. `homeproxy doctor` v obou případech vrací
exit 6 se skutečnou chybou historie. U chyby zápisu zkontrolujte volné místo
(`df -h /var`); poškozený soubor nebo překročená kapacita historie se uvolněním
místa neopraví.

Pro sledování, že YouTube a další aplikace nenarážejí na HTTPS kontrolu, hledejte
v aktivitě chyby `TLS-handshake-rejected` a `TLS-handshake-timeout`:

```sh
homeproxy --json status | jq '[.stats.activity[]|select(.error)|{host,error}]|group_by(.error,.host)|map({e:.[0].error,h:.[0].host,n:length})'
```

Opakující se chyby u jednoho hostu od stejného zařízení znamenají, že klient CA
nedůvěřuje; přidejte doménu do výjimek, nebo kontrolu pro ni nevybírejte.

### Jednoduchý health check

`scripts/homeproxy-healthcheck.py` (jen Python 3 stdlib, nic nemění) spustí
`homeproxy doctor` a `status`, ověří zdraví historie, volné místo na `/var` a
opakovaná selhání HTTPS kontroly u jednoho zařízení a hostu. Volitelně stáhne
`https://www.youtube.com/generate_204` přes proxy; adresu proxy (u LAN s přihlášením
včetně jména a hesla) čte jen z proměnné `HOMEPROXY_HEALTH_PROXY`, ne z argumentů.
Exit 0 = v pořádku, 1 = varování, 2 = porucha.

```sh
python3 scripts/homeproxy-healthcheck.py
HOMEPROXY_HEALTH_PROXY=http://127.0.0.1:17891 python3 scripts/homeproxy-healthcheck.py
```

Příklad výše používá loopback bez přihlášení. Adresu s heslem nepište do příkazové
řádky (zůstala by v historii shellu); uložte ji do souboru čitelného jen vámi
a načtěte ji, např. `set -a; . ~/.config/homeproxy-health.env; set +a`.

Pro pravidelný dohled jej lze spouštět uživatelským systemd timerem nebo cronem
(např. každých 15 minut) a sledovat nenulový exit v journalu. Instalace balíčku
timer nezakládá; je to vědomé rozhodnutí správce.

## Uložení pro správce

Daemon ukládá incidenty do svého state adresáře, v balíčku standardně
`/var/lib/homeproxy/diagnostics`. Adresář má oprávnění 0700 a soubory 0600;
desktop dostává report přes již autorizovaný lokální Unix socket. Export nečeká
na běžný řídicí mutex ani načtení provozní historie. Diagnostika má posledních
60 souhrnných vzorků, maximálně 10 incidentů / 20 MiB a 2 MiB na incident.
Každou minutu odstraňuje incidenty starší než sedm dní i při zdravém provozu.
Záznam použitý pro právě probíhající obnovu chrání do dokončení tohoto přechodu;
před další obnovou musí zachytit čerstvý stav.
Při chybě disku zůstává omezený paměťový záznam a stav uložení je vidět v aplikaci.

Příkazy pro správce: `homeproxy diagnostics status` a
`homeproxy --json diagnostics export`. GUI používá nativní zápis souboru,
nikoli pouze browserový download. Server a desktop balíčky musí mít stejnou verzi.

## Oprava nečinných HTTP spojení

Limit `tunnelIdleTimeoutSeconds` nově platí také pro obyčejný HTTP a HTTPS Inspect.
Obnovuje se při skutečném přenosu dat, nikoli podle celkového stáří spojení.
Uzavření uvolní kapacitu a nedokončenou origin/cache cestu. Aktivní dlouhý přenos
může pokračovat. Tím se opravuje lokálně reprodukovaná mezera z
analýzy hlášeného výpadku; bez provozních dat z postiženého počítače tím ještě
není potvrzena příčina konkrétního výpadku.

Reprodukční regrese: `scripts/test-linux-http-stall.py --expect-reclaimed`.
Skutečnou samoobnovu bez změn systémové služby ověřuje
`scripts/test-linux-diagnostics.py`, který pouze vlastnímu izolovanému daemonu
vloží testovací poruchu přijímání spojení a ověří soubor před opětovným bindem.

## English

Open **Home → Diagnostics and recovery → Export diagnostics**. The native app
saves a JSON file to Downloads and shows its path. Send that file when reporting an
issue; no terminal or automatic upload is required. It includes current state and
retained incidents, local IP addresses and counters, but no credentials, browsing
history, request contents or private keys. An unavailable daemon produces a clearly
partial desktop report.

The daemon supervises its local HTTP listener independently of the open window.
This does not test WAN access, DNS, individual sites or a TV's network connection.
Repeated, evidenced local failure is captured before a guarded runtime recovery.
Manual Stop is preserved; legitimate capacity/policy limits do not trigger recovery.
Recovery attempts are limited to three per hour and at least ten minutes apart,
persisted across daemon restarts. Failed recovery suspends the watchdog. Missing
durable incident or budget storage permits memory diagnostics but prevents automatic recovery.
Expired reports are removed periodically during healthy operation; the incident
used by a recovery remains protected through that transition.
HTTP and inspected HTTPS now release connections after configured byte inactivity,
while continuously active streams retain unlimited total lifetime.

## Obnova nastavení

HomeProxy načte soubor `settings.json` do 1 MiB včetně. Při ukládání počítá i s místem na vypnutí proxy. Pokud by se odsazený JSON nevešel, uloží se bez odsazení. Větší změnu aplikace odmítne ještě před přerušením spojení.

U staršího souboru o velikosti přesně 1 MiB záleží na obsahu. Pokud se nastavení po doplnění výchozích hodnot vejde i s `enabled: false`, načte se. Když už kompaktní JSON s `enabled: true` zabírá celý 1 MiB, na zápis `false` chybí jeden bajt. Proxy zůstane vypnutá v režimu obnovy. Původní soubor i záloha zůstanou beze změny. Před spuštěním zmenšete obsah souboru podle postupu níže.

Pokud jste během chyby čtení rozepsali změny, po automatické obnově je stále uvidíte. Před uložením si úpravy poznamenejte a v Nastavení zvolte **Zahodit změny**. Načtete tím obnovené nastavení a můžete úpravy zadat znovu.

Vedle souboru může být `settings.last-good.json`. Při načtení nebo uložení platného nastavení se HomeProxy pokusí aktualizovat tuto soukromou kopii. Oba soubory obsahují přihlašovací údaje. Nepřikládejte je k hlášení chyby. Záloha může být starší, například pokud při posledním uložení nebyla dostupná vybraná adresa sítě. Stav to hlásí v poli `settingsBackupStale`. Po změně klíče nebo přístupu zařízení na to upozorní i okno.

Když se vypnutí proxy nepodaří uložit, proxy zůstane zastavená a HomeProxy zkouší uložení znovu každých pět sekund. Do té doby stav obsahuje varování, že se po dalším spuštění může zapnout.

Při poškození souboru, neznámé verzi, překročení limitu nebo smazání `settings.json` vedle existující zálohy zůstane proxy vypnutá. Ve stavu najdete příčinu a cestu k souboru. HomeProxy automaticky neobnovuje stará oprávnění. Když soubor nejde přečíst, například kvůli právům, zkouší ho načíst znovu každých pět sekund. Po opravě poškozeného obsahu je nutný restart. Po úspěchu může obnovit dříve zapnutou proxy. Linuxová služba nadále odmítá nebezpečné vlastnictví, odkazy a přístup pro skupinu nebo ostatní uživatele.

1. Ve Windows ukončete HomeProxy přes nabídku ikony v oznamovací oblasti. V Linuxu zastavte službu příkazem `sudo systemctl stop homeproxy`.
2. Uchovejte soukromou kopii současného stavu. Opravte soubor na uvedené cestě. Před případným obnovením ze zálohy zkontrolujte hesla, povolené adresy, profily a hodnotu `enabled`. Starší záloha může vrátit odvolaný přístup. Novější formát nemusí fungovat ve starší aplikaci.
3. Ve Windows znovu spusťte aplikaci. V Linuxu ponechte soubor ve vlastnictví účtu služby s právy `0600`, spusťte `sudo systemctl start homeproxy` a ověřte `homeproxy status` a `homeproxy doctor`.

## Updating to 1.4.0 and returning to 1.3.0

Keep a private copy of `settings.json` before updating. The file contains access keys, so do not share it or attach it to a report.

- Windows: `%APPDATA%\cz.klidnasit.desktop\settings.json`. Close HomeProxy with **Quit** in the tray menu before copying.
- Linux: `/var/lib/homeproxy/settings.json`. For example, `sudo cp -p /var/lib/homeproxy/settings.json /root/homeproxy-settings-1.3.0.json`.

To return to 1.3.0:

1. Quit HomeProxy on Windows, or run `sudo systemctl stop homeproxy` on Linux.
2. Save a private copy of the current `settings.json` first, outside the HomeProxy folder. Keep the copy you made before updating as well.
3. Install version 1.3.0.
   - Windows: the installer reports a newer version and preselects **Uninstall before installing**. Choose **Do not uninstall** instead. If you do uninstall first, leave **Delete the application data** unchecked, because it also removes your settings and their backup.
   - Linux: confirm the downgrade when apt asks.
4. Version 1.3.0 normally continues with the current settings. If it does not accept them, stop it again and put the private copy back. On Linux the file must belong to the `homeproxy` user with mode `0600`. Check the access keys, blocked devices and profiles before starting, because an older copy may restore access you have since removed. Then open HomeProxy on Windows, or run `sudo systemctl start homeproxy` on Linux.

On Linux, version 1.3.0 accepts a settings file of up to 256 KiB, while 1.4.0 accepts up to 1 MiB. Do not restore an older usage history over a newer one.

HTTPS inspection and the return: inspection that was on stays on for all devices after the update, and HomeProxy moves none of them to a tunnel by itself. Version 1.3.0 knows only "all devices" and no exceptions. If you chose particular devices in 1.4.0, or if any device has to stay in the tunnel, version 1.3.0 uses a tunnel for everyone, so no device needs the certificate. If you turn inspection on there, it covers every device, including those you kept in the tunnel. The choice is stored separately in `https-inspection-devices-v1.json` next to `settings.json` and applies again after you update, even if you turned inspection on and off in 1.3.0 meanwhile. To keep it off, turn it off in 1.4.0. If that file cannot be read, the chosen devices use a tunnel, all other settings apply, and the window asks you to choose again; the damaged file is kept as `https-inspection-devices-v1.unreadable.json`. Decisions about single devices are in `https-device-status-v1.json`; if that file cannot be read or is incomplete, devices use a tunnel until you turn inspection back on in Settings. Do not delete it. If it is missing although it kept a device in the tunnel, devices use a tunnel in the same way until you confirm; if the choice file is missing too, that cannot be detected.

Since 1.4.0, a device assigned to a profile by IP address follows the limits and rules of that profile even when it signs in with the shared household key.
