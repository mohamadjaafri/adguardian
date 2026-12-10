# AdGuardian auf dem iPhone installieren — kostenlos (Sideloading)

Kein MacBook nötig, kein bezahlter Apple Developer Account (99 $/Jahr).
Stattdessen: Die App wird kostenlos in GitHub Actions gebaut
(`.github/workflows/build-ipa.yml`) und per **AltStore** mit deiner
eigenen, kostenlosen Apple ID auf dem iPhone installiert.

> **Ehrlicher Stand:** Dieser Weg wurde noch nie bis zum Ende
> durchgespielt. Der `.ipa`-Build in GitHub Actions ist neu und
> **noch nie erfolgreich gelaufen** — der iOS-Code wurde noch nie
> gebaut. Wenn der erste Workflow-Lauf fehlschlägt, steht der Fehler
> im Actions-Log, und der Workflow muss angepasst werden.
> Außerdem ist **nicht sicher, ob eine kostenlose Apple ID eine
> Network Extension mit Packet-Tunnel-Berechtigung überhaupt
> signieren darf** (siehe unten, „Wenn es nicht klappt“).
> Erst wenn die App auf einem echten iPhone läuft und der Zähler
> in der App steigt, ist bewiesen, dass Werbung geblockt wird.

## Was du brauchst

- iPhone mit iOS 17 oder neuer (das Projekt braucht iOS 17+),
  genug freien Speicher
- Windows-PC (Windows 10 oder neuer)
- Ein Datenkabel (USB-C bzw. Lightning)
- Eine Apple ID (kostenlos, die normale, mit der du dich auch im
  App Store anmeldest). Tipp: Nimm eine Apple ID, bei der die
  Zwei-Faktor-Authentifizierung schon eingerichtet ist — eine
  Apple ID, die noch nie auf einem Gerät angemeldet war, kann
  beim Signieren fehlschlagen.
- Ein GitHub-Konto, um das `.ipa`-Artefakt herunterzuladen
  (das Repo ist public, ein kostenloses Konto reicht)

## Schritt 1: Die .ipa aus GitHub Actions holen

1. Auf GitHub das Repo
   [mohamadjaafri/adguardian](https://github.com/mohamadjaafri/adguardian)
   öffnen.
2. Oben auf **Actions** klicken.
3. Links den Workflow **„Build unsigned .ipa (sideloading)“**
   auswählen.
4. Den neuesten Lauf auf dem `main`-Branch öffnen. Er muss grün
   sein (✓). Wenn er rot ist, ist der Build fehlgeschlagen —
   dann gibt es noch keine `.ipa`, und der Workflow muss erst
   repariert werden.
5. Ganz unten bei **Artifacts** auf **AdGuardian-ipa** klicken.
   Die Datei `AdGuardian.ipa` herunterladen und auf dem
   Windows-PC ablegen (z. B. auf dem Desktop).
   Das Artefakt bleibt 90 Tage lang verfügbar.
6. Die `.ipa` vom PC auf das iPhone kopieren, z. B. per iTunes/
   Dateiübertragung, per E-Mail an dich selbst oder in eine
   Cloud (iCloud Drive, OneDrive). Am einfachsten: In der
   **Dateien**-App auf dem iPhone ablegen.

> Hinweis: Die `.ipa` ist **unsigniert**. Sie wird erst beim
> Installieren durch AltStore mit deiner Apple ID signiert.
> Installiere niemals eine `.ipa` aus einer fremden Quelle —
> diese hier wird aus dem Code dieses Repos gebaut.

## Schritt 2: AltServer auf Windows installieren

AltStore braucht ein Helferprogramm auf dem PC, den **AltServer**.
Nur von der offiziellen Seite laden:
[altstore.io](https://altstore.io) (dort „Download AltServer
for Windows“).

1. **Vorher: iTunes und iCloud installieren — von apple.com,
   NICHT aus dem Microsoft Store.** Die Versionen aus dem
   Microsoft Store funktionieren mit AltServer nicht richtig.
   iTunes: https://www.apple.com/itunes/download/win64,
   iCloud: über die Apple-Seite suchen („iCloud für Windows“).
   Beide installieren und den PC danach neu starten.
2. AltServer von altstore.io herunterladen (ZIP), entpacken,
   `Setup.exe` ausführen und installieren.
3. AltServer als Administrator starten (Rechtsklick →
   „Als Administrator ausführen“). In der Taskleiste unten
   rechts erscheint ein kleines Rauten-Symbol (◇).
4. iPhone per Kabel an den PC anschließen, iPhone entsperren
   und **„Diesem Computer vertrauen“** antippen.
5. In iTunes das iPhone auswählen und **„Mit diesem iPhone
   über WLAN synchronisieren“** aktivieren — das braucht man
   später für die Neusignierung ohne Kabel.
6. Auf dem iPhone (iOS 16 oder neuer): **Einstellungen →
   Datenschutz & Sicherheit → Entwicklermodus** einschalten.
   Das iPhone startet dann einmal neu.

## Schritt 3: AltStore aufs iPhone installieren

1. In der Taskleiste auf das AltServer-Symbol (◇) klicken →
   **Install AltStore** → dein iPhone auswählen.
2. Mit deiner Apple ID anmelden (E-Mail + Passwort, danach
   ggf. den Zwei-Faktor-Code eingeben).
3. Warten, bis AltServer „AltStore Installed“ meldet.
4. Auf dem iPhone: **Einstellungen → Allgemein → VPN &
   Geräteverwaltung** → unter „Entwickler-App“ deine Apple ID
   antippen → **Vertrauen**.
5. AltStore auf dem iPhone öffnen.

## Schritt 4: AdGuardian in AltStore installieren

1. In AltStore unten auf **My Apps** → oben auf **+**.
2. Die Datei `AdGuardian.ipa` aus der Dateien-App auswählen.
3. AltStore signiert die App jetzt mit deiner Apple ID und
   installiert sie. Das dauert ein bis zwei Minuten.
4. AdGuardian öffnen. Beim ersten Einschalten des Schutzes
   fragt iOS, ob eine VPN-Konfiguration hinzugefügt werden
   darf: **Erlauben** antippen.
5. In der App den Schalter einschalten. Der Status muss
   „connected“ werden.
6. Testen: Eine Seite mit Werbung öffnen (z. B. eine Seite
   mit DoubleClick-Anzeigen) — der „Blocked“-Zähler muss
   steigen. Eine normale Seite (z. B. example.com) muss
   normal laden, der „Forwarded“-Zähler steigt.

## Die 7-Tage-Regel (wichtig!)

Mit einer kostenlosen Apple ID ist eine sideloadete App nur
**7 Tage** gültig. Danach startet sie nicht mehr, bis sie neu
signiert wurde.

- AltStore signiert automatisch neu, **bevor** die 7 Tage
  ablaufen — aber nur, wenn iPhone und PC im selben WLAN sind
  und AltServer auf dem PC läuft.
- Also: Den PC ab und zu (mindestens einmal pro Woche) mit
  laufendem AltServer im selben WLAN wie das iPhone lassen.
  AltStore zeigt in „My Apps“ an, in wie vielen Tagen eine App
  abläuft.
- Wenn eine App abgelaufen ist: iPhone und PC ins gleiche WLAN,
  AltServer starten, in AltStore auf **Refresh All** tippen.

## Das 3-Apps-Limit

Mit einer kostenlosen Apple ID darfst du höchstens **3 Apps**
gleichzeitig per Sideloading installiert haben — AltStore selbst
zählt dabei mit. Wenn du schon 3 Apps hast, musst du erst eine
deinstallieren, bevor AdGuardian dazu kann.

## Wenn es nicht klappt

- **„Could not find AltServer“:** PC und iPhone im selben WLAN?
  AltServer läuft? iPhone per Kabel anschließen und erneut
  versuchen. Firewall: AltServer durch die Windows-Firewall
  lassen.
- **Fehler -22411 beim Anmelden:** Die Apple ID wurde noch nie
  auf einem Gerät verwendet. Melde dich zuerst einmal mit
  dieser Apple ID auf dem iPhone (App Store / iCloud) an.
- **AltStore lässt sich nicht installieren:** iTunes/iCloud
  wirklich von apple.com (nicht Microsoft Store)? Entwickler-
  modus auf dem iPhone an? iPhone vertraut dem PC?
- **AdGuardian lässt sich in AltStore nicht signieren /
  installieren:** Das kann an der **Packet-Tunnel-Berechtigung**
  liegen. Eine Network Extension braucht eine spezielle
  Berechtigung von Apple, und es ist nicht dokumentiert, ob
  eine kostenlose Apple ID sie bekommt. Wenn AltStore hier
  mit einem Berechtigungs-/Entitlements-Fehler abbricht, ist
  das eine Apple-Einschränkung — dann hilft nur der Weg über
  einen bezahlten Apple Developer Account (TestFlight) oder
  ein Mac mit Xcode und eigener Signierung. Melde den genauen
  Fehlertext, dann kann der Workflow / die Entitlements
  angepasst werden (z. B. App Group entfernen, falls die das
  Problem ist).
- **App startet, aber der Tunnel verbindet sich nicht:**
  In der App den Schalter aus- und wieder einschalten.
  Unter **Einstellungen → Allgemein → VPN & Geräteverwaltung**
  prüfen, ob AdGuardian dort als VPN steht. iPhone einmal
  neu starten.
- **GitHub-Workflow rot:** Im Actions-Log steht die genaue
  Fehlermeldung (meist `xcodebuild`-Fehler). Das ist ein
  Build-Problem im Repo, kein AltStore-Problem.

## Alternative: SideStore

Wer den PC nicht jede Woche laufen lassen will, kann sich
**SideStore** ansehen (ebenfalls kostenlos, Open Source):
Die Neusignierung läuft dort direkt auf dem iPhone über ein
integriertes VPN, dafür ist die Ersteinrichtung deutlich
aufwendiger. Für den Anfang ist AltStore der einfachere Weg.
