=== SMTP Mailer with fallback ===
Contributors: pCoLaSD, holzhannes
Tags: email, smtp, phpmailer, failover, multisite
Requires at least: 5.5
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.3.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Send WordPress email via SMTP with a primary and an automatic fallback account, configured in the admin.

== Description ==

* Configure the SMTP server directly in WordPress (Settings -> SMTP; network admin on multisite).
* Primary SMTP account plus optional fallback account. The fallback is used automatically
  within the same wp_mail() call when the primary account fails (connection, TLS, authentication,
  server errors). No retry is made once a server has accepted the message for some recipients,
  so no duplicates are sent.
* Per account: host, port, encryption (SSL/TLS, STARTTLS, none), username, password,
  From (name + address), Reply-To (name + address), timeout.
* Test email for each account separately or in automatic mode.
* Detailed error diagnostics: every failure is classified (DNS, connection refused, firewall/timeout,
  wrong port/encryption combination, certificate expired/self-signed/wrong host name, login failed,
  app password required, sender or recipient rejected, rate limits ...) with the server response
  and a concrete hint what to check. Test results include the redacted SMTP log.
* Connection test without sending an email: DNS, connection, TLS, certificate details, EHLO
  capabilities, login and sender address check (MAIL FROM + RSET), step by step.
* Admin notification on failover: all administrators (super admins on multisite) receive an
  email through the fallback account with the error details of the primary account. Throttled
  (default: at most once per hour, suppressed failovers are counted). Never sent by the connection
  test. Recipients can be changed with the filter `smtp_mailer_fb_notification_recipients`.
* Log of failovers, notifications, failed deliveries and configuration changes (never contains passwords).
  Developers can hook into `smtp_mailer_fb_failover` for alerting.

= Password security =

* Passwords are encrypted with XChaCha20-Poly1305 (libsodium, authenticated encryption) and are
  never shown again in the admin (write-only field).
* The key is not stored in the database. Recommended: define a dedicated key in wp-config.php:
  `define( 'SMTP_MAILER_FB_KEY', '...at least 32 random characters...' );`
  The settings page shows a freshly generated key. Without it, the key is derived from AUTH_KEY and
  SECURE_AUTH_KEY. Switching to SMTP_MAILER_FB_KEY later migrates stored passwords automatically.
* The password is put into PHPMailer only immediately before the SMTP transaction and wiped
  afterwards, so other plugins' phpmailer_init callbacks never see it.
* If you change or lose the key, re-enter the passwords.

= Upgrading from "WP SMTP Config" 2.x =

The plugin was renamed (new folder `smtp-mailer-fb`). Install and activate it, then deactivate and
delete the old "WP SMTP Config". On activation all settings, the encrypted passwords and the log are
taken over automatically. An existing `WP_SMTP_CONFIG_KEY` keeps working; you may rename it to
`SMTP_MAILER_FB_KEY` (same value). Filters and actions now use the prefix `smtp_mailer_fb_`.

= Upgrading from 1.x =

Existing `WP_SMTP_*` constants in wp-config.php keep working as primary account until settings are
saved in the admin. The settings page offers a one-click import; remove the constants afterwards.

== Installation ==

1. Upload the `smtp-mailer-fb` folder to `/wp-content/plugins/`.
2. Activate the plugin (network-activate on multisite to manage it network-wide).
3. Optional but recommended: add `SMTP_MAILER_FB_KEY` to wp-config.php.
4. Go to Settings -> SMTP, enter the accounts and send test emails for both accounts.

== Changelog ==

= 2.3.1 =
* Plugin Check: all global variables, transients, nonces and form fields use the full prefix
  `smtp_mailer_fb_` (no more short prefix `smfb_`).

= 2.3.0 =
* Renamed to "SMTP Mailer with fallback" (slug and text domain `smtp-mailer-fb`) for WordPress.org;
  all classes, options, hooks and constants use the prefix `smtp_mailer_fb_` / `SMTP_Mailer_FB_`.
  Settings are migrated automatically on activation; `WP_SMTP_CONFIG_KEY` is still supported.
* Plugin Check fixes: nonce verification before reading any form data, escaped exception message,
  translators comment, no Update URI header, no manual textdomain loading, tested up to 7.1.
* Translations are loaded from translate.wordpress.org (German .po file included for import).

= 2.2.0 =
* New: email notification to all administrators when the fallback account is used, sent through the
  fallback account, with cause, server response and hint of the primary account's failure.
* New: settings for the notification (on/off, maximum frequency); throttled failovers are counted
  and reported in the next notification. The automatic test email bypasses the throttle so the
  notification can be tested; the connection test never sends it.

= 2.1.0 =
* New: detailed error diagnostics with cause, server response and hint (also in the log).
* New: step-by-step connection test (no email is sent) incl. certificate details.
* New: redacted SMTP log for test emails (credentials, base64 credentials and message content removed).
* Fix: a silent server (e.g. STARTTLS selected on port 465) blocked sending for up to 300 seconds
  because PHPMailer's internal SMTP time limit ignored the configured timeout.

= 2.0.0 =
* Settings are managed in the WordPress admin instead of wp-config.php constants.
* New: fallback SMTP account with automatic failover.
* New: encrypted password storage (libsodium), write-only password field.
* New: configurable timeout, per-account test email, event and audit log.
* New: German translation.
* Security: OWASP Top 10:2025 review (see SECURITY.md).
* Requires WordPress 5.5 and PHP 7.4.

= 1.3.0 =
* Code rework, copy button for settings, fixed default sending address.

= 1.2.0 =
* Fixed network admin page, added Reply-To, security validations.

= 1.1.1 =
* Fixed bug with port configuration

= 1.1.0 =
* Added config for custom from address

= 1.0 =
* Initial release
