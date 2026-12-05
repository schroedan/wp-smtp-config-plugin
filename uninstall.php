<?php
/**
 * Remove all plugin data (including encrypted passwords) on uninstall.
 *
 * @package SMTP_Mailer_FB
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$smtp_mailer_fb_options = array( 'smtp_mailer_fb_settings', 'smtp_mailer_fb_log', 'smtp_mailer_fb_notify_state' );

foreach ( $smtp_mailer_fb_options as $smtp_mailer_fb_option ) {
	delete_option( $smtp_mailer_fb_option );
	if ( is_multisite() ) {
		delete_site_option( $smtp_mailer_fb_option );
	}
}

if ( is_multisite() ) {
	$smtp_mailer_fb_sites = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $smtp_mailer_fb_sites as $smtp_mailer_fb_site_id ) {
		switch_to_blog( $smtp_mailer_fb_site_id );
		foreach ( $smtp_mailer_fb_options as $smtp_mailer_fb_option ) {
			delete_option( $smtp_mailer_fb_option );
		}
		restore_current_blog();
	}
}
