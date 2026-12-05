<?php
/**
 * Storage, validation and retrieval of SMTP account settings.
 *
 * @package SMTP_Mailer_FB
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SMTP_Mailer_FB_Settings {

	const OPTION     = 'smtp_mailer_fb_settings';
	const LOG_OPTION = 'smtp_mailer_fb_log';
	const LOG_MAX    = 25;

	const SLOT_PRIMARY  = 'primary';
	const SLOT_FALLBACK = 'fallback';

	const ENCRYPTIONS = array( 'none', 'ssl', 'tls' );

	/** @var array|null Per-request cache of decrypted account configs. */
	private static $cache = null;

	/**
	 * Network mode: multisite and plugin network-activated -> settings are stored
	 * network-wide and managed in the network admin only.
	 *
	 * @return bool
	 */
	public static function is_network_mode() {
		if ( ! is_multisite() ) {
			return false;
		}
		$plugins = get_site_option( 'active_sitewide_plugins', array() );
		return is_array( $plugins ) && isset( $plugins[ plugin_basename( SMTP_MAILER_FB_FILE ) ] );
	}

	/**
	 * One-time migration from the plugin's former name "WP SMTP Config"
	 * (options wp_smtp_config_*). Runs on activation; existing new options are never overwritten.
	 *
	 * @param bool $network_wide Network activation.
	 */
	public static function migrate_from_wp_smtp_config( $network_wide = false ) {
		$map = array(
			'wp_smtp_config_settings'     => self::OPTION,
			'wp_smtp_config_log'          => self::LOG_OPTION,
			'wp_smtp_config_notify_state' => 'smtp_mailer_fb_notify_state',
		);
		foreach ( $map as $old => $new ) {
			if ( is_multisite() && $network_wide ) {
				$value = get_site_option( $old, null );
				if ( null !== $value && null === get_site_option( $new, null ) ) {
					update_site_option( $new, $value );
				}
			} else {
				$value = get_option( $old, null );
				if ( null !== $value && null === get_option( $new, null ) ) {
					add_option( $new, $value, '', false );
				}
			}
		}
		self::flush_cache();
	}

	/** @return array */
	public static function slots() {
		return array( self::SLOT_PRIMARY, self::SLOT_FALLBACK );
	}

	/**
	 * Default values of one account.
	 *
	 * @return array
	 */
	public static function account_defaults() {
		return array(
			'enabled'       => false,
			'host'          => '',
			'port'          => 587,
			'encryption'    => 'tls',
			'username'      => '',
			'password'      => '', // Encrypted blob (never plaintext).
			'from_email'    => '',
			'from_name'     => '',
			'replyto_email' => '',
			'replyto_name'  => '',
			'timeout'       => 15,
		);
	}

	/* ------------------------------------------------------------------ *
	 * Raw storage
	 * ------------------------------------------------------------------ */

	/** @return array Raw stored settings (passwords encrypted). */
	public static function get_raw() {
		$value = self::is_network_mode() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		if ( ! is_array( $value ) ) {
			$value = array();
		}
		$accounts = isset( $value['accounts'] ) && is_array( $value['accounts'] ) ? $value['accounts'] : array();
		$out      = array(
			'accounts' => array(),
			'notify'   => self::sanitize_notify( isset( $value['notify'] ) && is_array( $value['notify'] ) ? $value['notify'] : self::notify_defaults() ),
		);
		foreach ( self::slots() as $slot ) {
			$stored                   = isset( $accounts[ $slot ] ) && is_array( $accounts[ $slot ] ) ? $accounts[ $slot ] : array();
			$out['accounts'][ $slot ] = array_merge( self::account_defaults(), array_intersect_key( $stored, self::account_defaults() ) );
		}
		return $out;
	}

	/**
	 * Persist settings. Not autoloaded, so the encrypted blobs are only read when needed.
	 *
	 * @param array $settings Settings as returned by get_raw().
	 * @return void
	 */
	public static function save_raw( array $settings ) {
		$settings['version'] = 2;
		if ( self::is_network_mode() ) {
			update_site_option( self::OPTION, $settings );
		} elseif ( false === get_option( self::OPTION, false ) ) {
			add_option( self::OPTION, $settings, '', false );
		} else {
			update_option( self::OPTION, $settings, false );
		}
		self::$cache = null;
	}

	/** @return array Defaults of the fallback notification. */
	public static function notify_defaults() {
		return array(
			'enabled'  => true,
			'interval' => 60,
		);
	}

	/**
	 * @param array $input Raw notification settings (stored or submitted).
	 * @return array{enabled:bool,interval:int}
	 */
	public static function sanitize_notify( array $input ) {
		$interval = isset( $input['interval'] ) ? trim( (string) $input['interval'] ) : '60';
		$interval = ( '' !== $interval && ctype_digit( $interval ) ) ? (int) $interval : 60;
		return array(
			'enabled'  => ! empty( $input['enabled'] ),
			'interval' => max( 0, min( 1440, $interval ) ),
		);
	}

	/** @return array{enabled:bool,interval:int} */
	public static function get_notify_settings() {
		$raw = self::get_raw();
		return $raw['notify'];
	}

	/** @return bool True if at least the primary host is stored in the database. */
	public static function has_stored_primary() {
		$raw = self::get_raw();
		return '' !== $raw['accounts'][ self::SLOT_PRIMARY ]['host'];
	}

	/* ------------------------------------------------------------------ *
	 * Runtime accounts
	 * ------------------------------------------------------------------ */

	/**
	 * Get a ready-to-use account configuration including the decrypted password.
	 * Returns null if the slot is not configured / not enabled.
	 *
	 * The primary account falls back to the legacy WP_SMTP_* constants from
	 * wp-config.php as long as nothing has been saved in the admin, so that an
	 * update from 1.x never silently breaks mail delivery.
	 *
	 * @param string $slot Slot.
	 * @return array|null
	 */
	public static function get_account( $slot ) {
		if ( null === self::$cache ) {
			self::$cache = array();
			$raw         = self::get_raw();
			foreach ( self::slots() as $s ) {
				self::$cache[ $s ] = self::build_runtime_account( $s, $raw['accounts'][ $s ] );
			}
			if ( null === self::$cache[ self::SLOT_PRIMARY ] && ! self::has_stored_primary() ) {
				self::$cache[ self::SLOT_PRIMARY ] = self::legacy_account();
			}
		}
		return isset( self::$cache[ $slot ] ) ? self::$cache[ $slot ] : null;
	}

	/** Reset the per-request cache. */
	public static function flush_cache() {
		self::$cache = null;
	}

	/**
	 * @param string $slot   Slot.
	 * @param array  $stored Stored account.
	 * @return array|null
	 */
	private static function build_runtime_account( $slot, array $stored ) {
		// Re-validate stored values (defence against tampered database content).
		$stored['host']       = self::sanitize_host( (string) $stored['host'] );
		$stored['encryption'] = in_array( $stored['encryption'], self::ENCRYPTIONS, true ) ? $stored['encryption'] : 'tls';
		$stored['port']       = max( 1, min( 65535, (int) $stored['port'] ) );
		$stored['timeout']    = max( 1, min( 120, (int) $stored['timeout'] ) );
		$stored['username']   = self::sanitize_username( (string) $stored['username'] );
		foreach ( array( 'from_email', 'replyto_email' ) as $field ) {
			$stored[ $field ] = self::sanitize_email_value( (string) $stored[ $field ] );
		}
		foreach ( array( 'from_name', 'replyto_name' ) as $field ) {
			$stored[ $field ] = self::sanitize_name( (string) $stored[ $field ] );
		}
		if ( '' === $stored['host'] ) {
			return null;
		}
		if ( self::SLOT_FALLBACK === $slot && empty( $stored['enabled'] ) ) {
			return null;
		}

		$password       = '';
		$password_error = false;
		if ( '' !== $stored['password'] ) {
			$reencrypt = false;
			$plain     = SMTP_Mailer_FB_Crypto::decrypt( $stored['password'], $slot, $reencrypt );
			if ( null === $plain ) {
				$password_error = true;
			} else {
				$password = $plain;
				if ( $reencrypt ) {
					self::reencrypt_password( $slot, $plain );
				}
			}
		}

		$account                   = $stored;
		$account['slot']           = $slot;
		$account['password']       = $password;
		$account['password_error'] = $password_error;
		$account['source']         = 'database';
		return $account;
	}

	/**
	 * Upgrade a password blob to the current key (after SMTP_MAILER_FB_KEY was added).
	 *
	 * @param string $slot  Slot.
	 * @param string $plain Plaintext password.
	 */
	private static function reencrypt_password( $slot, $plain ) {
		$blob = SMTP_Mailer_FB_Crypto::encrypt( $plain, $slot );
		if ( false === $blob ) {
			return;
		}
		$raw                                    = self::get_raw();
		$raw['accounts'][ $slot ]['password'] = $blob;
		$cache                                  = self::$cache;
		self::save_raw( $raw );
		self::$cache = $cache;
	}

	/* ------------------------------------------------------------------ *
	 * Legacy wp-config.php constants (1.x)
	 * ------------------------------------------------------------------ */

	/** @return bool */
	public static function legacy_constants_defined() {
		return defined( 'WP_SMTP_HOST' ) && is_string( WP_SMTP_HOST ) && '' !== WP_SMTP_HOST;
	}

	/**
	 * Build an account from the 1.x constants.
	 *
	 * @return array|null
	 */
	public static function legacy_account() {
		if ( ! self::legacy_constants_defined() ) {
			return null;
		}
		$host = self::sanitize_host( WP_SMTP_HOST );
		if ( '' === $host ) {
			return null;
		}
		$account            = self::account_defaults();
		$account['enabled'] = true;
		$account['host']    = $host;

		$enc                   = defined( 'WP_SMTP_ENCRYPTION' ) && is_string( WP_SMTP_ENCRYPTION ) ? strtolower( WP_SMTP_ENCRYPTION ) : 'none';
		$account['encryption'] = in_array( $enc, self::ENCRYPTIONS, true ) ? $enc : 'none';
		$port                  = defined( 'WP_SMTP_PORT' ) ? (int) WP_SMTP_PORT : 0;
		$account['port']       = ( $port >= 1 && $port <= 65535 ) ? $port : 25;

		if ( defined( 'WP_SMTP_USER' ) && is_string( WP_SMTP_USER ) ) {
			$account['username'] = self::sanitize_username( WP_SMTP_USER );
		}
		if ( defined( 'WP_SMTP_PASSWORD' ) && is_string( WP_SMTP_PASSWORD ) ) {
			$account['password'] = WP_SMTP_PASSWORD;
		}
		if ( defined( 'WP_SMTP_FROM' ) && is_string( WP_SMTP_FROM ) ) {
			$parts                 = self::parse_address( WP_SMTP_FROM );
			$account['from_email'] = $parts['email'];
			$account['from_name']  = $parts['name'];
		}
		if ( defined( 'WP_SMTP_REPLYTO' ) && is_string( WP_SMTP_REPLYTO ) ) {
			$parts                    = self::parse_address( WP_SMTP_REPLYTO );
			$account['replyto_email'] = $parts['email'];
			$account['replyto_name']  = $parts['name'];
		}
		$account['slot']           = self::SLOT_PRIMARY;
		$account['password_error'] = false;
		$account['source']         = 'wp-config';
		return $account;
	}

	/**
	 * Parse "Name <mail@example.com>" or "mail@example.com".
	 *
	 * @param string $raw Raw address.
	 * @return array{email:string,name:string}
	 */
	public static function parse_address( $raw ) {
		$raw   = trim( (string) $raw );
		$name  = '';
		$email = $raw;
		if ( preg_match( '/^(.*)<([^<>]+)>$/', $raw, $m ) ) {
			$name  = trim( $m[1], " \t\"'" );
			$email = trim( $m[2] );
		}
		return array(
			'email' => self::sanitize_email_value( $email ),
			'name'  => self::sanitize_name( $name ),
		);
	}

	/* ------------------------------------------------------------------ *
	 * Validation / sanitizing
	 * ------------------------------------------------------------------ */

	/**
	 * Validate submitted form values of one account.
	 *
	 * Plain-text password handling: an empty password field keeps the stored
	 * password, "delete_password" removes it, any other value is encrypted.
	 *
	 * @param string $slot     Slot.
	 * @param array  $input    Unslashed user input.
	 * @param array  $existing Currently stored account.
	 * @param array  $errors   Collected error messages (by reference).
	 * @return array Account ready to be stored.
	 */
	public static function sanitize_account( $slot, array $input, array $existing, array &$errors ) {
		$label = self::slot_label( $slot );
		$out   = self::account_defaults();

		$out['enabled'] = self::SLOT_PRIMARY === $slot ? true : ! empty( $input['enabled'] );

		// Host.
		$host_raw    = isset( $input['host'] ) ? (string) $input['host'] : '';
		$out['host'] = self::sanitize_host( $host_raw );
		if ( '' !== trim( $host_raw ) && '' === $out['host'] ) {
			/* translators: %s: account label */
			$errors[] = sprintf( __( '%s: The SMTP host is not a valid host name or IP address.', 'smtp-mailer-fb' ), $label );
		}
		if ( self::SLOT_FALLBACK === $slot && $out['enabled'] && '' === $out['host'] ) {
			/* translators: %s: account label */
			$errors[] = sprintf( __( '%s: Please enter an SMTP host or disable the fallback account.', 'smtp-mailer-fb' ), $label );
		}

		// Encryption.
		$enc               = isset( $input['encryption'] ) ? (string) $input['encryption'] : 'tls';
		$out['encryption'] = in_array( $enc, self::ENCRYPTIONS, true ) ? $enc : 'tls';

		// Port.
		$port_raw = isset( $input['port'] ) ? trim( (string) $input['port'] ) : '';
		if ( '' === $port_raw ) {
			$out['port'] = self::default_port( $out['encryption'] );
		} elseif ( ctype_digit( $port_raw ) && (int) $port_raw >= 1 && (int) $port_raw <= 65535 ) {
			$out['port'] = (int) $port_raw;
		} else {
			$out['port'] = self::default_port( $out['encryption'] );
			/* translators: %s: account label */
			$errors[] = sprintf( __( '%s: The port must be a number between 1 and 65535.', 'smtp-mailer-fb' ), $label );
		}

		// Timeout.
		$timeout_raw = isset( $input['timeout'] ) ? trim( (string) $input['timeout'] ) : '';
		if ( '' === $timeout_raw ) {
			$out['timeout'] = 15;
		} elseif ( ctype_digit( $timeout_raw ) && (int) $timeout_raw >= 1 && (int) $timeout_raw <= 120 ) {
			$out['timeout'] = (int) $timeout_raw;
		} else {
			/* translators: %s: account label */
			$errors[] = sprintf( __( '%s: The timeout must be between 1 and 120 seconds.', 'smtp-mailer-fb' ), $label );
		}

		// Username.
		$out['username'] = self::sanitize_username( isset( $input['username'] ) ? (string) $input['username'] : '' );

		// Addresses.
		foreach ( array( 'from', 'replyto' ) as $kind ) {
			$email_raw = isset( $input[ $kind . '_email' ] ) ? trim( (string) $input[ $kind . '_email' ] ) : '';
			$email     = self::sanitize_email_value( $email_raw );
			if ( '' !== $email_raw && '' === $email ) {
				$errors[] = sprintf(
					/* translators: 1: account label, 2: field label */
					__( '%1$s: "%2$s" is not a valid email address.', 'smtp-mailer-fb' ),
					$label,
					'from' === $kind ? __( 'From email', 'smtp-mailer-fb' ) : __( 'Reply-To email', 'smtp-mailer-fb' )
				);
			}
			$out[ $kind . '_email' ] = $email;
			$out[ $kind . '_name' ]  = self::sanitize_name( isset( $input[ $kind . '_name' ] ) ? (string) $input[ $kind . '_name' ] : '' );
		}

		// Password (write-only).
		$out['password'] = isset( $existing['password'] ) ? (string) $existing['password'] : '';
		$new_password    = isset( $input['password'] ) ? (string) $input['password'] : '';
		if ( ! empty( $input['delete_password'] ) ) {
			$out['password'] = '';
		} elseif ( '' !== $new_password ) {
			if ( strlen( $new_password ) > 1024 || preg_match( '/[\x00\r\n]/', $new_password ) ) {
				/* translators: %s: account label */
				$errors[] = sprintf( __( '%s: The password contains invalid characters or is too long.', 'smtp-mailer-fb' ), $label );
			} else {
				$blob = SMTP_Mailer_FB_Crypto::encrypt( $new_password, $slot );
				if ( false === $blob ) {
					/* translators: %s: account label */
					$errors[] = sprintf( __( '%s: The password could not be stored because no secure encryption key is available. Define SMTP_MAILER_FB_KEY in wp-config.php.', 'smtp-mailer-fb' ), $label );
				} else {
					$out['password'] = $blob;
				}
			}
		}
		$new_password = null;

		// If the host was removed, drop all other data of the slot as well.
		if ( '' === $out['host'] && self::SLOT_PRIMARY === $slot ) {
			$out['password'] = '';
		}

		return $out;
	}

	/**
	 * @param string $encryption Encryption.
	 * @return int
	 */
	public static function default_port( $encryption ) {
		switch ( $encryption ) {
			case 'ssl':
				return 465;
			case 'tls':
				return 587;
			default:
				return 25;
		}
	}

	/**
	 * Accept host names, IPv4 and IPv6 addresses only. Rejects PHPMailer's
	 * special syntax ("host1;host2", "tls://host:port") to keep the
	 * configuration unambiguous.
	 *
	 * @param string $host Raw host.
	 * @return string Sanitized host or '' if invalid.
	 */
	public static function sanitize_host( $host ) {
		$host = strtolower( trim( (string) $host ) );
		if ( '' === $host || strlen( $host ) > 253 ) {
			return '';
		}
		$bare = trim( $host, '[]' );
		if ( filter_var( $bare, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return '[' . $bare . ']';
		}
		if ( filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return $host;
		}
		if ( preg_match( '/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/', $host ) ) {
			return $host;
		}
		return '';
	}

	/**
	 * @param string $username Raw username.
	 * @return string
	 */
	public static function sanitize_username( $username ) {
		$username = preg_replace( '/[\x00-\x1F\x7F]/', '', (string) $username );
		return substr( trim( $username ), 0, 255 );
	}

	/**
	 * @param string $email Raw email.
	 * @return string Valid email or ''.
	 */
	public static function sanitize_email_value( $email ) {
		$email = trim( (string) $email );
		// Reject instead of "repairing": sanitize_email() silently strips characters
		// (e.g. CR/LF from injection attempts) and could yield a different address.
		if ( '' === $email || strlen( $email ) > 254 || sanitize_email( $email ) !== $email || ! is_email( $email ) ) {
			return '';
		}
		return $email;
	}

	/**
	 * Display names: no line breaks (header injection), no tags, limited length.
	 *
	 * @param string $name Raw name.
	 * @return string
	 */
	public static function sanitize_name( $name ) {
		$name = sanitize_text_field( (string) $name );
		$name = str_replace( array( '<', '>', '"' ), '', $name );
		return function_exists( 'mb_substr' ) ? mb_substr( $name, 0, 200 ) : substr( $name, 0, 200 );
	}

	/**
	 * @param string $slot Slot.
	 * @return string
	 */
	public static function slot_label( $slot ) {
		return self::SLOT_FALLBACK === $slot ? __( 'Fallback SMTP account', 'smtp-mailer-fb' ) : __( 'Primary SMTP account', 'smtp-mailer-fb' );
	}

	/* ------------------------------------------------------------------ *
	 * Event log (failovers / failures) — never contains secrets.
	 * ------------------------------------------------------------------ */

	/**
	 * @param string $type    'failover', 'failure', 'change' or 'notice'.
	 * @param string $message Message (will be truncated).
	 */
	public static function log_event( $type, $message ) {
		$log = self::get_log();
		array_unshift(
			$log,
			array(
				'time'    => time(),
				'type'    => in_array( $type, array( 'failover', 'failure', 'change', 'notice' ), true ) ? $type : 'failure',
				'message' => self::truncate( wp_strip_all_tags( (string) $message ), 1000 ),
			)
		);
		$log = array_slice( $log, 0, self::LOG_MAX );
		if ( self::is_network_mode() ) {
			update_site_option( self::LOG_OPTION, $log );
		} elseif ( false === get_option( self::LOG_OPTION, false ) ) {
			add_option( self::LOG_OPTION, $log, '', false );
		} else {
			update_option( self::LOG_OPTION, $log, false );
		}
	}

	/** @return array */
	public static function get_log() {
		$log = self::is_network_mode() ? get_site_option( self::LOG_OPTION, array() ) : get_option( self::LOG_OPTION, array() );
		return is_array( $log ) ? $log : array();
	}

	/** Remove all log entries. */
	public static function clear_log() {
		if ( self::is_network_mode() ) {
			delete_site_option( self::LOG_OPTION );
		} else {
			delete_option( self::LOG_OPTION );
		}
	}

	/**
	 * @param string $text Text.
	 * @param int    $max  Max length.
	 * @return string
	 */
	public static function truncate( $text, $max ) {
		if ( function_exists( 'mb_strlen' ) ) {
			return mb_strlen( $text ) > $max ? mb_substr( $text, 0, $max ) . '…' : $text;
		}
		return strlen( $text ) > $max ? substr( $text, 0, $max ) . '…' : $text;
	}
}
