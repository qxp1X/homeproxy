## HomeProxy {{VERSION}}

**Česky**

HomeProxy ve výchozím nastavení nepotřebuje na žádném zařízení certifikát. Kontrolu HTTPS si můžete zapnout jen tam, kde ji chcete.

- **Bez certifikátu.** Postup s certifikátem se ukáže, jen když zapnete kontrolu HTTPS.
- **Kontrola HTTPS po zařízeních.** Vyberete jednotlivá zařízení, ostatní používají tunel. Pokud už kontrolu zapnutou máte, zůstane na všech zařízeních, dokud si nevyberete jinak.
- Vybrané zařízení, které certifikát opakovaně odmítá, může HomeProxy samo přepnout na tunel.
- Tlačítka Spustit, Zastavit, Povolit a Zakázat platí jen pro stav, který vidíte při stisknutí. Když se mezitím změní, nic se neodešle a okno to napíše.
- Vypnutí platí hned. Když je soubor nastavení poškozený, proxy zůstane vypnutá a okno ukáže příčinu i cestu k souboru.
- **Změna chování:** zařízení přiřazené k profilu podle IP adresy se řídí limity a pravidly profilu, i když se přihlásí společným klíčem domácnosti.

**Instalace**

- **Windows 10/11 (x64):** stáhněte [HomeProxy-Setup-x64.exe](https://github.com/{{REPOSITORY}}/releases/download/{{TAG}}/HomeProxy-Setup-x64.exe) a spusťte ho. Instalátor není digitálně podepsaný, proto Windows hlásí neznámého vydavatele. Ověřte, že soubor pochází z této stránky, a zvolte **Další informace → Přesto spustit**.
- **Ubuntu 22.04 a novější (amd64):** stáhněte [HomeProxy-Ubuntu-amd64.tar.gz](https://github.com/{{REPOSITORY}}/releases/download/{{TAG}}/HomeProxy-Ubuntu-amd64.tar.gz) a v terminálu spusťte:

  ```sh
  tar -xzf HomeProxy-Ubuntu-amd64.tar.gz
  ./HomeProxy-Ubuntu-amd64/install.sh
  ```

  Instalátor zkontroluje, že se balíčky stáhly celé, nainstaluje službu i aplikaci a přidá vás do skupiny `homeproxy-admin`. Potom se odhlaste a znovu přihlaste.

**Aktualizace z 1.3.0**

1. Uložte si soukromou kopii nastavení. Obsahuje přístupové klíče, nikomu ji neposílejte. Ve Windows je to `%APPDATA%\cz.klidnasit.desktop\settings.json`, v Ubuntu `/var/lib/homeproxy/settings.json`.
2. Nainstalujte novou verzi přes stávající. Ve Windows zvolte **Neodinstalovat**, předvolená je odinstalace.

**Návrat na 1.3.0:** nainstalujte [verzi 1.3.0](https://github.com/{{REPOSITORY}}/releases/tag/v1.3.0) a ve Windows znovu zvolte **Neodinstalovat**. [Celý postup je anglicky](https://github.com/{{REPOSITORY}}/blob/{{TAG}}/docs/diagnostics-and-recovery.md#updating-to-140-and-returning-to-130).

**English**

By default, HomeProxy needs no certificate on any device. You can turn on HTTPS inspection only where you want it.

- **No certificate needed.** The certificate steps appear only when you turn on HTTPS inspection.
- **HTTPS inspection per device.** Choose individual devices; the others use a tunnel. If inspection is already on, it stays on for all devices until you choose otherwise.
- HomeProxy may move a selected device that keeps rejecting the certificate to the tunnel by itself.
- Start, Stop, Allow and Block act only on the state shown when you press the button. If it changes in the meantime, nothing is sent and the window tells you.
- Stop takes effect immediately. If the settings file is damaged, the proxy stays off and the window shows the cause and the file path.
- **Changed behavior:** a device assigned to a profile by IP address follows that profile's limits and rules even when it signs in with the shared household key.

**Installation**

- **Windows 10/11 (x64):** download [HomeProxy-Setup-x64.exe](https://github.com/{{REPOSITORY}}/releases/download/{{TAG}}/HomeProxy-Setup-x64.exe) and run it. The installer is not code-signed, so Windows reports an unknown publisher. Make sure the file came from this page and choose **More info → Run anyway**.
- **Ubuntu 22.04 or newer (amd64):** download [HomeProxy-Ubuntu-amd64.tar.gz](https://github.com/{{REPOSITORY}}/releases/download/{{TAG}}/HomeProxy-Ubuntu-amd64.tar.gz) and run in a terminal:

  ```sh
  tar -xzf HomeProxy-Ubuntu-amd64.tar.gz
  ./HomeProxy-Ubuntu-amd64/install.sh
  ```

  The installer checks that the packages downloaded intact, installs the service and the app and adds you to the `homeproxy-admin` group. Sign out and back in afterwards.

**Updating from 1.3.0**

1. Keep a private copy of your settings. It contains access keys, so do not share it. On Windows it is `%APPDATA%\cz.klidnasit.desktop\settings.json`, on Ubuntu `/var/lib/homeproxy/settings.json`.
2. Install the new version over the current one. On Windows choose **Do not uninstall**; uninstalling is preselected.

**Returning to 1.3.0:** install [version 1.3.0](https://github.com/{{REPOSITORY}}/releases/tag/v1.3.0) and on Windows choose **Do not uninstall** again. [Full steps](https://github.com/{{REPOSITORY}}/blob/{{TAG}}/docs/diagnostics-and-recovery.md#updating-to-140-and-returning-to-130).

License / Licence: [{{LICENSE}}](https://github.com/{{REPOSITORY}}/blob/{{TAG}}/LICENSE), [third-party licenses / licence třetích stran](https://github.com/{{REPOSITORY}}/blob/{{TAG}}/THIRD-PARTY-LICENSES.txt)

Full list of changes / Úplný seznam změn: [CHANGELOG.md](https://github.com/{{REPOSITORY}}/blob/{{TAG}}/CHANGELOG.md)

Checksums for all files / Kontrolní součty všech souborů: [SHA256SUMS.txt](https://github.com/{{REPOSITORY}}/releases/download/{{TAG}}/SHA256SUMS.txt) (`sha256sum --check --ignore-missing SHA256SUMS.txt`).

To confirm the files were built by this repository's release workflow / Původ souborů z release workflow tohoto repozitáře ověříte: `gh attestation verify <file> --repo {{REPOSITORY}}`.
