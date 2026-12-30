# Změny / Changelog

## 1.4.0

**Česky**

HomeProxy funguje bez certifikátu a volitelnou kontrolu HTTPS zapnete jen na zařízeních, kde ji chcete. K tomu řada oprav spolehlivosti. Uložené nastavení zůstává, aktualizovat můžete přes stávající verzi. Změnit se mohou limity zařízení přiřazených k profilu podle IP adresy, viz níže.

- **Certifikát není potřeba.** Ve výchozím stavu na žádné zařízení nic neinstalujete a okno to jasně říká. Postup s certifikátem se ukáže, jen když zapnete kontrolu HTTPS.
- **Kontrola HTTPS po zařízeních.** Vyberete profily nebo tento počítač, ostatní zařízení používají tunel. HomeProxy zařízení pozná podle přihlášení z profilu, ne podle IP adresy.
- **Vybrané zařízení bez certifikátu přestane hlásit chyby.** Když opakovaně odmítá certifikát na různých webech, HomeProxy ho může přepnout na tunel. Kontrolu můžete v Nastavení obnovit.
- **Kdo má kontrolu zapnutou, tomu zůstane na všech zařízeních**, dokud si sám nevybere jinak. HomeProxy v tomto režimu samo nikoho nepřepne. V Nastavení jen ukáže zařízení, které certifikát opakovaně odmítá, a nabídne pro něj tunel.
- **Tlačítka dělají to, co ukazují.** Když se stav změní, zatímco tlačítko držíte, HomeProxy neodešle opačný příkaz ani nezakáže jiné zařízení. Napíše, že se nic nestalo, a můžete stisknout znovu.
- **Změna přístupového klíče je jistější.** Pokud služba neodpoví, okno klíč skryje, dokud neověří, který platí. Když nastavení mezitím změnil někdo jiný, nic se nepřepíše.
- **Vypnutí zůstane vypnutím.** Proxy se zastaví, i když se nastavení nepodaří uložit. HomeProxy vás upozorní a uložení zkouší znovu každých pět sekund.
- **Poškozené nastavení nezmizí.** Proxy zůstane vypnutá a okno ukáže příčinu i cestu k souboru. Soubor opravte a HomeProxy restartujte. Pokud šlo jen o dočasnou chybu čtení, nastavení se načte samo. Vedle souboru se ukládá záložní kopie `settings.last-good.json`.
- **Profily platí i s domácím klíčem.** Limity a pravidla zařízení přiřazeného podle IP adresy se použijí i tehdy, když se přihlásí společným klíčem.
- **Přesnější měsíční limity** po nečekaném ukončení a při snížení limitu.
- **Méně výpadků připojení.** Chyba místního DNS už neukončí proxy a přihlášená zařízení se po restartu znovu připojí bez zadávání klíče.
- Aktualizované bezpečnostní knihovny a seznam certifikačních autorit pro šifrované DNS.
- **Licence:** od verze 1.4.0 je HomeProxy pod licencí Apache-2.0, verze 1.3.0 zůstává pod GPL-3.0-or-later.

Před aktualizací si uložte soukromou kopii nastavení. Ve Windows je to `%APPDATA%\cz.klidnasit.desktop\settings.json`, v Linuxu `/var/lib/homeproxy/settings.json`. Postup návratu k 1.3.0 je [zde anglicky](docs/diagnostics-and-recovery.md#updating-to-140-and-returning-to-130).

**English**

HomeProxy works without a certificate, and you can turn on optional HTTPS inspection only for the devices you choose. It also brings many reliability fixes. Your saved settings are kept, and you can install it over the current version. Limits may change for devices assigned to a profile by IP address, as described below.

- **No certificate needed.** By default you install nothing on any device, and the window says so clearly. The certificate steps appear only when you turn on HTTPS inspection.
- **HTTPS inspection per device.** Choose profiles or this computer; other devices use a tunnel. HomeProxy recognizes a device by the sign-in from its profile, not by its IP address.
- **A selected device without the certificate stops showing errors.** If it keeps rejecting the certificate on different sites, HomeProxy may move it to the tunnel. You can turn inspection back on in Settings.
- **If inspection is on now, it stays on for all devices** until you choose otherwise. In this mode HomeProxy moves nobody by itself. Settings only shows a device that keeps rejecting the certificate and offers a tunnel for it.
- **Buttons do what they show.** If the state changes while you hold a button, HomeProxy no longer sends the opposite command or blocks a different device. It tells you nothing was sent, and you can press again.
- **Safer access key changes.** If the service does not answer, the window hides the key until it knows which one is valid. If the settings were changed elsewhere in the meantime, nothing is overwritten.
- **Off stays off.** The proxy stops even when the settings cannot be saved. HomeProxy warns you and retries every five seconds.
- **Damaged settings are kept.** The proxy stays off and the window shows the cause and the file path. Repair the file and restart HomeProxy. After a temporary read error, the settings load by themselves. A backup copy is kept next to the file as `settings.last-good.json`.
- **Profiles apply with the household key too.** Limits and rules of a device assigned by IP address now apply when it signs in with the shared key.
- **More accurate monthly limits** after an unexpected shutdown and when a limit is lowered.
- **Fewer dropped connections.** A local DNS error no longer stops the proxy, and signed-in devices reconnect after a restart without entering the key again.
- Updated security libraries and the list of certificate authorities used for encrypted DNS.
- **License:** from 1.4.0 HomeProxy is licensed under Apache-2.0; 1.3.0 stays under GPL-3.0-or-later.

Keep a private copy of your settings before updating: `%APPDATA%\cz.klidnasit.desktop\settings.json` on Windows, `/var/lib/homeproxy/settings.json` on Linux. See [how to return to 1.3.0](docs/diagnostics-and-recovery.md#updating-to-140-and-returning-to-130).
