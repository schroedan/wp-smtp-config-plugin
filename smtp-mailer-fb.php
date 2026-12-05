<?php
/**
 * Plugin Name:       SMTP Mailer with fallback
 * Plugin URI:        https://github.com/holzhannes/wp-smtp-config-plugin
 * Description:       Send all WordPress email through an external SMTP server. Configure a primary and an optional fallback SMTP account directly in the WordPress admin; the fallback is used automatically when the primary account fails.
 * Version:           2.3.1
 * Requires at least: 5.5
 * Requires PHP:      7.4
 * Author:            Daniel Schröder, holzhannes
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       smtp-mailer-fb
 *
 * @package SMTP_Mailer_FB
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SMTP_MAILER_FB_VERSION', '2.3.1' );
define( 'SMTP_MAILER_FB_FILE', __FILE__ );
define( 'SMTP_MAILER_FB_DIR', plugin_dir_path( __FILE__ ) );

require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-crypto.php';
require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-settings.php';
require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-plugin.php';

SMTP_Mailer_FB_Plugin::init();

register_activation_hook( __FILE__, array( 'SMTP_Mailer_FB_Settings', 'migrate_from_wp_smtp_config' ) );

if ( is_admin() ) {
	require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-admin.php';
	SMTP_Mailer_FB_Admin::init();
}
