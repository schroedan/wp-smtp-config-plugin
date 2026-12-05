<?php
/**
 * Runtime integration with wp_mail().
 *
 * @package SMTP_Mailer_FB
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SMTP_Mailer_FB_Plugin {

	/**
	 * Restrict sending to one account (used by the test function).
	 * null = normal operation (primary, then fallback).
	 *
	 * @var string|null
	 */
	private static $forced_slot = null;

	/**
	 * Report of the most recent send attempt (for the admin test function).
	 *
	 * @var array
	 */
	private static $last_report = array();

	/**
	 * Keep SMTP transcripts in the report (admin test function only).
	 *
	 * @var bool
	 */
	private static $diagnostic = false;

	/**
	 * Result of the most recent admin notification attempt (null = none attempted).
	 *
	 * @var array|null
	 */
	private static $last_notification = null;

	/** Register hooks. */
	public static function init() {
		// Late priority: run after other wp_mail filters, right before the PHPMailer instance is (re)used.
		add_filter( 'wp_mail', array( __CLASS__, 'install_mailer' ), PHP_INT_MAX );
		add_filter( 'wp_mail_from', array( __CLASS__, 'filter_from' ), 20 );
		add_filter( 'wp_mail_from_name', array( __CLASS__, 'filter_from_name' ), 20 );
		add_action( 'phpmailer_init', array( __CLASS__, 'phpmailer_init' ), 10 );
	}


	/**
	 * Ensure the global $phpmailer is our failover-capable subclass.
	 *
	 * wp_mail() only creates a new PHPMailer when the global is not a PHPMailer
	 * instance, so a subclass placed here is picked up and reused. Foreign
	 * subclasses (other plugins, test mocks) are left untouched; in that case
	 * only the primary account is applied via phpmailer_init (no failover).
	 *
	 * @param array $atts wp_mail() arguments (returned unchanged).
	 * @return array
	 */
	public static function install_mailer( $atts ) {
		global $phpmailer;

		if ( null === self::active_account() ) {
			return $atts;
		}

		if ( ! class_exists( 'PHPMailer\\PHPMailer\\PHPMailer', false ) ) {
			require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
			require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
			require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';
		}
		if ( ! class_exists( 'WP_PHPMailer', false ) && file_exists( ABSPATH . WPINC . '/class-wp-phpmailer.php' ) ) {
			require_once ABSPATH . WPINC . '/class-wp-phpmailer.php';
		}
		require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-diagnostics.php';
		require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-mailer.php';
		require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-notifier.php';

		if ( $phpmailer instanceof SMTP_Mailer_FB_Mailer ) {
			return $atts;
		}

		$replaceable = array( 'PHPMailer\\PHPMailer\\PHPMailer', 'WP_PHPMailer' );
		if ( null === $phpmailer || ! is_object( $phpmailer ) || in_array( get_class( $phpmailer ), $replaceable, true ) ) {
			$phpmailer = new SMTP_Mailer_FB_Mailer( true ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
			$phpmailer::$validator = static function ( $email ) {
				return (bool) is_email( $email );
			};
		}

		return $atts;
	}

	/**
	 * Fallback path for foreign PHPMailer instances: apply the primary account
	 * the classic way. Our own subclass applies credentials only inside send().
	 *
	 * @param PHPMailer\PHPMailer\PHPMailer $mailer Mailer.
	 */
	public static function phpmailer_init( $mailer ) {
		if ( class_exists( 'SMTP_Mailer_FB_Mailer', false ) && $mailer instanceof SMTP_Mailer_FB_Mailer ) {
			return;
		}
		$account = self::active_account();
		if ( null !== $account ) {
			self::apply_account( $mailer, $account, true );
		}
	}

	/**
	 * Configure a PHPMailer instance for one account.
	 *
	 * @param PHPMailer\PHPMailer\PHPMailer $mailer       Mailer.
	 * @param array                         $account      Runtime account.
	 * @param bool                          $with_secret  Also set the password.
	 */
	public static function apply_account( $mailer, array $account, $with_secret ) {
		$mailer->isSMTP();
		$mailer->Host       = $account['host'];
		$mailer->Port       = (int) $account['port'];
		$mailer->Timeout    = (int) $account['timeout'];
		// PHPMailer waits up to SMTP::$Timelimit (default 300 s) for each server reply,
		// independent of Timeout. Limit it as well, so a silent server triggers the failover quickly.
		$mailer->getSMTPInstance()->Timelimit = (int) $account['timeout'];
		$mailer->SMTPSecure = in_array( $account['encryption'], array( 'ssl', 'tls' ), true ) ? $account['encryption'] : '';
		// Only opportunistic STARTTLS for "none"; explicit TLS/SSL is enforced by SMTPSecure.
		$mailer->SMTPAutoTLS = true;
		$mailer->SMTPDebug   = 0;

		if ( '' !== $account['username'] ) {
			$mailer->SMTPAuth = true;
			$mailer->Username = $account['username'];
			$mailer->Password = $with_secret ? $account['password'] : '';
		} else {
			$mailer->SMTPAuth = false;
			$mailer->Username = '';
			$mailer->Password = '';
		}

		if ( '' !== $account['from_email'] ) {
			$name = self::resolve_from_name( $account );
			$name = '' !== $name ? $name : $mailer->FromName;
			$mailer->setFrom( $account['from_email'], $name, false );
		}
	}

	/* ------------------------------------------------------------------ *
	 * From / From name filters
	 * ------------------------------------------------------------------ */

	/**
	 * @param string $from Current from address.
	 * @return string
	 */
	public static function filter_from( $from ) {
		$account = self::active_account();
		return ( null !== $account && '' !== $account['from_email'] ) ? $account['from_email'] : $from;
	}

	/**
	 * @param string $name Current from name.
	 * @return string
	 */
	public static function filter_from_name( $name ) {
		$account = self::active_account();
		if ( null === $account ) {
			return $name;
		}
		$resolved = self::resolve_from_name( $account );
		return '' !== $resolved ? $resolved : $name;
	}

	/**
	 * Sender name of an account; an empty fallback name inherits the primary's name.
	 *
	 * @param array $account Account.
	 * @return string
	 */
	public static function resolve_from_name( array $account ) {
		if ( '' !== $account['from_name'] ) {
			return $account['from_name'];
		}
		if ( SMTP_Mailer_FB_Settings::SLOT_FALLBACK === $account['slot'] ) {
			$primary = SMTP_Mailer_FB_Settings::get_account( SMTP_Mailer_FB_Settings::SLOT_PRIMARY );
			if ( null !== $primary && '' !== $primary['from_name'] ) {
				return $primary['from_name'];
			}
		}
		return '';
	}

	/* ------------------------------------------------------------------ *
	 * Account chain
	 * ------------------------------------------------------------------ */

	/**
	 * The account that is tried first.
	 *
	 * @return array|null
	 */
	public static function active_account() {
		$chain = self::account_chain();
		return $chain ? $chain[0] : null;
	}

	/**
	 * Ordered list of accounts to try.
	 *
	 * @return array[]
	 */
	public static function account_chain() {
		if ( null !== self::$forced_slot ) {
			$account = SMTP_Mailer_FB_Settings::get_account( self::$forced_slot );
			return $account ? array( $account ) : array();
		}
		$chain = array();
		foreach ( SMTP_Mailer_FB_Settings::slots() as $slot ) {
			$account = SMTP_Mailer_FB_Settings::get_account( $slot );
			if ( null !== $account ) {
				$chain[] = $account;
			}
		}
		return $chain;
	}

	/**
	 * @param string|null $slot Slot or null for normal operation.
	 */
	public static function force_slot( $slot ) {
		self::$forced_slot = in_array( $slot, SMTP_Mailer_FB_Settings::slots(), true ) ? $slot : null;
	}

	/** @param array $report Report. */
	public static function set_last_report( array $report ) {
		self::$last_report = $report;
	}

	/** @return array */
	public static function get_last_report() {
		return self::$last_report;
	}

	/** @param array|null $result Notification result. */
	public static function set_last_notification( $result ) {
		self::$last_notification = is_array( $result ) ? $result : null;
	}

	/** @return array|null */
	public static function get_last_notification() {
		return self::$last_notification;
	}

	/** @param bool $on Enable diagnostic mode (keeps transcripts). */
	public static function set_diagnostic( $on ) {
		self::$diagnostic = (bool) $on;
	}

	/** @return bool */
	public static function is_diagnostic() {
		return self::$diagnostic;
	}

	/** @return bool True while the admin test function restricts the account. */
	public static function is_forced() {
		return null !== self::$forced_slot;
	}
}
