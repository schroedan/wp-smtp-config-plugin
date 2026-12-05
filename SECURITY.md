# Sicherheitsprüfung SMTP Mailer with fallback 2.0.0 – 2.2.0 – OWASP Top 10:2025

Stand: 04.12.2026. Grundlage: Code-Review aller Dateien plus dynamische Tests in einer echten
WordPress-Installation (Trunk 7.3-alpha, Single-Site und Multisite) mit Test-SMTP-Servern.

## Ergebnis

Keine offenen Schwachstellen mit hohem oder mittlerem Risiko. Bei der Prüfung gefundene Mängel
wurden behoben (siehe „Behobene Befunde“). Verbleibende Restrisiken sind unten dokumentiert.

## Prüfung je Kategorie

| Kategorie | Maßnahmen im Plugin | Getestet |
|---|---|---|
| **A01 Broken Access Control** (inkl. SSRF) | Capability-Prüfung `manage_options` bzw. `manage_network_options` beim Verarbeiten (`load-`-Hook) **und** beim Rendern; aktionsgebundene Nonces (`smtp_mailer_fb_save`, `smtp_mailer_fb_test`, `smtp_mailer_fb_import`, `smtp_mailer_fb_clear_log`); nur POST für Änderungen; Post/Redirect/Get; Multisite: Verwaltung nur im Netzwerk-Admin, kein Menü für Seiten-Admins. | Redakteur → 403; POST ohne Nonce → 403; Nonce einer anderen Aktion → 403; unbekannte Aktion → 400; Seiten-Admin im Multisite → kein Zugriff. |
| **A02 Security Misconfiguration** | Sichere Standards (STARTTLS, Port 587, Timeout 15 s); Warnung bei „keine Verschlüsselung“ mit Login; `SMTPDebug = 0`; TLS-Zertifikatsprüfung bleibt immer aktiv (keine Option zum Abschalten); `X-Frame-Options`/`Referrer-Policy` auf der Einstellungsseite; `ABSPATH`-Guard in jeder Datei; `index.php` in Unterordnern. | Selbstsigniertes Zertifikat wird abgelehnt (`unknown ca`). |
| **A03 Software Supply Chain Failures** | Keine Fremdabhängigkeiten; nutzt nur WordPress-eigenes PHPMailer und libsodium/sodium_compat. **Neu:** Header `Update URI`, damit das gleichnamige wordpress.org-Plugin `smtp-mailer-fb` diesen Fork nicht per Update überschreiben kann. | – |
| **A04 Cryptographic Failures** | Passwort mit XChaCha20-Poly1305 (AEAD), zufällige 192-Bit-Nonce, an den Slot gebunden (AAD). Schlüssel nie in der DB: `SMTP_MAILER_FB_KEY` (≥ 32 Zeichen) oder AUTH_KEY/SECURE_AUTH_KEY; Standard-Salts werden abgelehnt; Schlüsselableitung per BLAKE2b mit Domänentrennung; Option nicht autoloaded; Passwortfeld nur zum Schreiben (`autocomplete="new-password"`); bei fehlender Krypto wird **kein** Klartext gespeichert (fail closed). | Kein Klartext in der DB; vertauschte Chiffrate → erkannt; falscher Schlüssel → sauberer Fehler; Migration Salts → Konstante automatisch. |
| **A05 Injection** | Header-Injection: Namen ohne CR/LF/`<>"`, E-Mails werden strikt geprüft und **abgelehnt** statt „repariert“; Host nur Hostname/IPv4/IPv6 (PHPMailer-Sondersyntax `a;b`, `tls://` abgelehnt); Port/Timeout ganzzahlig mit Bereich; Verschlüsselung per Whitelist; alle Ausgaben escaped (`esc_html`, `esc_attr`, `esc_url`); keine eigenen SQL-Abfragen, keine Shell. | XSS-Payloads in Host/Name/E-Mail und im Log werden escaped ausgegeben; Header-Injection in Absender abgelehnt. |
| **A06 Insecure Design** | Passwort wird erst in `send()` gesetzt und danach gelöscht, sodass andere Plugins es in `phpmailer_init` nicht sehen. Failover nur bei Transportfehlern, nicht nach Teilzustellung (keine Duplikate). Rate-Limit für Test-Mails (5/min/Benutzer). Fremde PHPMailer-Unterklassen werden nicht ersetzt. | Fremder `phpmailer_init`-Hook sieht leeres Passwort; Teilzustellung → kein Failover. |
| **A07 Authentication Failures** | Nutzt WordPress-Anmeldung/-Capabilities; Passwort wird nie zurückgegeben, auch nicht nach Validierungsfehlern; Warnung bei SMTP-AUTH ohne erzwungene Verschlüsselung. | Passwort taucht nicht im HTML auf. |
| **A08 Software or Data Integrity Failures** | AEAD schützt das Passwort vor Manipulation; gespeicherte Einstellungen werden beim Lesen erneut validiert (Host, Port, Adressen usw.), nicht nur beim Speichern; nur bekannte Schlüssel werden übernommen (`array_intersect_key`); Array-Injection in Formularen wird verworfen. | Manipulierte Werte → abgelehnt. |
| **A09 Logging & Alerting Failures** | Protokoll für Failover, fehlgeschlagene Zustellung, Konfigurationsänderung, Import und Leeren des Protokolls, jeweils mit Benutzer. Keine Geheimnisse (Passwort wird zusätzlich aus Fehlermeldungen entfernt), begrenzt auf 25 Einträge. Action `smtp_mailer_fb_failover` für eigene Benachrichtigungen. | Einträge vorhanden, escaped. |
| **A10 Mishandling of Exceptional Conditions** | Entschlüsselungsfehler, fehlende Schlüssel, Timeouts und Exceptions werden abgefangen und verständlich gemeldet; `finally` setzt den Testmodus immer zurück; kurzes Timeout statt PHPMailer-Standard 300 s. | Beide Server aus → `wp_mail()` liefert `false` mit kombinierter Fehlermeldung, kein Fatal. |

## Behobene Befunde während der Prüfung

1. **Absenderadressen mit Steuerzeichen wurden still umgebaut** (`sanitize_email` machte aus
   `a@b.com\r\nBcc: x@y.z` die Adresse `a@b.comBccxy.z`). Jetzt wird die Eingabe abgelehnt.
2. **Fatal Error bei der ersten Admin-Meldung** (`(array) false` → `[false]`). Behoben (A10).
3. **Fehlender `Update URI`**: Ein Update vom fremden wordpress.org-Plugin hätte den Code ersetzen
   können (A03). Header ergänzt.
4. **DB-Werte wurden zur Laufzeit nicht erneut geprüft** (A08). Ergänzt.
5. **Konfigurationsänderungen wurden nicht protokolliert** (A09). Ergänzt.
6. Aus dem Original 1.3.0: Formular-`action` zeigte im Netzwerk-Admin auf den Site-Admin;
   Site-Admins im Multisite sahen eine Seite für netzwerkweite Einstellungen. Behoben.

## Restrisiken (bewusst akzeptiert)

* **Umkehrbare Verschlüsselung:** SMTP braucht das Klartext-Passwort. Wer `wp-config.php`
  **und** die Datenbank lesen oder PHP-Code ausführen kann, kommt an das Passwort heran. Schutz
  besteht gegen DB-Dumps, Backups und SQL-Injection in anderen Plugins. Empfehlung: eigenes
  SMTP-Konto bzw. App-Passwort nur für WordPress verwenden.
* **SSRF/Port-Scan durch Administratoren:** Admins können beliebige Hosts eintragen und per
  Test-Mail Erreichbarkeit prüfen. Admins können ohnehin Plugins installieren, daher akzeptiert.
* **Fremde PHPMailer-Unterklasse:** Ersetzt ein anderes Plugin den Mailer, greift nur das
  Hauptkonto über `phpmailer_init` (ohne Failover); das Passwort ist dann für spätere
  `phpmailer_init`-Callbacks sichtbar.
* **Verschlüsselung „Keine“:** PHPMailer versucht STARTTLS opportunistisch; bietet der Server es
  nicht an, wird im Klartext übertragen (UI warnt).

## Nachtrag 2.1.0: Fehlerdiagnose und Verbindungstest

| Kategorie | Bewertung |
|---|---|
| **A04 / A09 Offenlegung von Geheimnissen im Protokoll** | Der SMTP-Mitschnitt läuft auf Debug-Stufe 3, auf der PHPMailer Zugangsdaten selbst ausblendet (Stufe 4 würde sie zeigen und wird nicht verwendet). Zusätzlich schwärzt das Plugin alles, was der Client nach `AUTH` bis zur abschließenden Serverantwort sendet, 334-Challenges, das Passwort im Klartext und als Base64 (auch `\0user\0pass`) sowie den kompletten Nachrichteninhalt zwischen `DATA` und `.`. Getestet für PLAIN und LOGIN, mit Erfolg und Fehlschlag: kein Leck im HTML, im Transient oder im Log. |
| **A01** | Verbindungstest nur mit derselben Capability und einer eigenen Nonce (`smtp_mailer_fb_conntest`), gemeinsames Rate-Limit mit der Test-Mail. |
| **A02 / A04 Zertifikatsabruf ohne Prüfung** | Nur wenn die verifizierte Verbindung an einem Zertifikatsfehler scheitert, baut der Verbindungstest eine zweite Verbindung **ohne** Zertifikatsprüfung auf, um das Zertifikat anzuzeigen. Über diese Verbindung werden **keine** Zugangsdaten gesendet (nur Handshake, ggf. EHLO/STARTTLS, QUIT). Der echte Versand prüft Zertifikate weiterhin immer. |
| **A06** | Der Verbindungstest prüft die Absenderadresse per `MAIL FROM` + `RSET`; es wird nie `RCPT`/`DATA` gesendet, also keine Mail. |
| **A10** | Gefunden und behoben: PHPMailer wartete unabhängig vom Timeout bis zu 300 s (`SMTP::$Timelimit`) auf Serverantworten. Ein stummer Server verzögerte dadurch jede Mail und den Failover um 5 Minuten. Das Limit folgt jetzt dem konfigurierten Timeout. |
| **A05** | Alle Diagnosetexte, Serverantworten und Mitschnitte werden escaped ausgegeben (`esc_html` in `<code>`/`<pre>`). Server-Antworten können beliebigen Text enthalten. |

Restrisiko: Der Mitschnitt einer Test-Mail enthält Hostnamen, Empfänger- und Absenderadresse sowie
Serverantworten. Er wird nur dem auslösenden Administrator angezeigt und als Transient für maximal
120 Sekunden gespeichert. Im dauerhaften Protokoll stehen nur Zusammenfassung, Serverantwort und Hinweis.

## Nachtrag 2.2.0: Admin-Benachrichtigung bei Fallback

| Kategorie | Bewertung |
|---|---|
| **A06 Insecure Design / A10** | Versand über eine eigene Mailer-Instanz direkt über das Fallback-Konto, **nicht** über `wp_mail()`: kein Überschreiben des gerade sendenden globalen Mailers, keine Rekursion, kein erneuter Failover, keine `phpmailer_init`-Hooks (Passwort bleibt für andere Plugins unsichtbar). Fehler beim Benachrichtigen werden abgefangen und protokolliert, die eigentliche Mail gilt trotzdem als zugestellt. |
| **A06 Missbrauch/Mail-Flut** | Drosselung (Standard 60 Minuten, 0–1440 einstellbar); unterdrückte Fälle werden gezählt. Header `Auto-Submitted: auto-generated` und `X-Auto-Response-Suppress: All` verhindern Abwesenheits-Antwortschleifen. |
| **A01 / Datenschutz** | Empfänger sind nur Administratoren (Multisite: Super-Admins), je eine eigene Mail, sodass niemand die Adressen der anderen sieht. Die Benachrichtigung enthält Host, Port, Verschlüsselung und Fehlerdetails, aber **weder Benutzername noch Passwort, Betreff, Empfänger oder Inhalt** der auslösenden Mail. Das Passwort wird zusätzlich aus Fehlermeldungen entfernt. Erweiterbar nur per Code-Filter `smtp_mailer_fb_notification_recipients`; die Adressen werden validiert. |
| **A05 Injection** | Betreff aus dem Seitennamen (PHPMailer entfernt Zeilenumbrüche in Headern), Klartext-Mail ohne HTML. Einstellungen werden typisiert gespeichert (bool, Ganzzahl 0–1440). |
| **A09** | Jede gesendete Benachrichtigung und jeder Fehlschlag beim Benachrichtigen steht im Protokoll. |

Restrisiko: Fällt auch das Fallback-Konto aus, kann keine Benachrichtigung gesendet werden; der Fehler steht dann nur im Protokoll. Für Alarmierung über andere Kanäle steht die Action `smtp_mailer_fb_failover` zur Verfügung.

## Nachtrag 2.3.0: Umbenennung und Plugin-Check-Befunde

* **A01 / CSRF:** Die Aktion wird jetzt über ihr Nonce-Feld (`smtp_mailer_fb_nonce_{aktion}`) bestimmt und die Nonce
  geprüft, bevor irgendein anderes Formularfeld gelesen wird; jeder Handler prüft sie zusätzlich selbst.
  Ungültige/abgelaufene Nonce → `wp_nonce_ays()`. Vorher wurde `smtp_mailer_fb_action` vor der Prüfung gelesen
  (nicht ausnutzbar, aber unsauber).
* **A05:** Die Exception-Meldung, die an `wp_mail_failed` geht, ist jetzt HTML-escaped. Die Admin-Ausgabe
  dekodiert sie vor dem erneuten Escapen, damit nichts doppelt kodiert erscheint.
* **A03:** siehe Tabelle (Slug-Wechsel statt `Update URI`).
* **A04:** Krypto-Kennungen (`wpsc1:`-Präfix, Kontext- und AAD-Strings) bleiben bewusst unverändert, damit
  bestehende Passwort-Chiffrate nach der Umbenennung weiter entschlüsselt werden; `WP_SMTP_CONFIG_KEY`
  wird weiterhin als Schlüssel akzeptiert (identische Schlüsselableitung).
* PHP_CodeSniffer (WordPress-Standard: Security, I18n, PrefixAllGlobals, DB, DevelopmentFunctions u. a.):
  keine Befunde.
