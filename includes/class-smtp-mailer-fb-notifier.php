<?php
/**
 * Admin notification when the fallback account had to be used.
 *
 * The notification is sent directly through the fallback account with a
 * separate mailer instance (not via wp_mail()), so that it neither interferes
 * with the message currently being sent nor triggers filters, hooks or
 * another failover.
 *
 * @package SMTP_Mailer_FB
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SMTP_Mailer_FB_Notifier {

	const STATE_OPTION = 'smtp_mailer_fb_notify_state';

	/**
	 * Notify the administrators about a failover, respecting the throttle interval.
	 *
	 * @param array $report  Per-account report of the send attempt (primary failed, fallback succeeded).
	 * @param bool  $is_test True for the admin test email (bypasses the throttle, does not change its state).
	 * @return array{sent:bool,recipients:int,reason:string}
	 */
	public static function maybe_notify( array $report, $is_test = false ) {
		$settings = SMTP_Mailer_FB_Settings::get_notify_settings();
		if ( empty( $settings['enabled'] ) ) {
			return self::result( false, 0, __( 'Notifications are disabled.', 'smtp-mailer-fb' ) );
		}

		$fallback = SMTP_Mailer_FB_Settings::get_account( SMTP_Mailer_FB_Settings::SLOT_FALLBACK );
		if ( null === $fallback || ! empty( $fallback['password_error'] ) ) {
			return self::result( false, 0, __( 'The fallback account is not available.', 'smtp-mailer-fb' ) );
		}

		$recipients = self::recipients();
		if ( empty( $recipients ) ) {
			return self::result( false, 0, __( 'No administrator with a valid email address found.', 'smtp-mailer-fb' ) );
		}

		// Throttle: at most one notification per interval; count suppressed failovers.
		$state      = self::get_state();
		$interval   = (int) $settings['interval'] * MINUTE_IN_SECONDS;
		$suppressed = (int) $state['suppressed'];
		if ( ! $is_test && $interval > 0 && $state['last_sent'] > 0 && ( time() - $state['last_sent'] ) < $interval ) {
			$state['suppressed'] = $suppressed + 1;
			self::save_state( $state );
			return self::result( false, 0, __( 'Throttled: a notification was already sent recently.', 'smtp-mailer-fb' ) );
		}

		$error = self::send( $fallback, $recipients, $report, $is_test ? 0 : $suppressed, (int) $settings['interval'] );
		if ( '' !== $error ) {
			SMTP_Mailer_FB_Settings::log_event(
				'failure',
				/* translators: %s: error message */
				sprintf( __( 'The admin notification about the fallback could not be sent: %s', 'smtp-mailer-fb' ), $error )
			);
			return self::result( false, 0, $error );
		}

		if ( ! $is_test ) {
			self::save_state(
				array(
					'last_sent'  => time(),
					'suppressed' => 0,
				)
			);
		}
		SMTP_Mailer_FB_Settings::log_event(
			'notice',
			/* translators: %d: number of recipients */
			sprintf( _n( 'Admin notification about the fallback sent to %d recipient.', 'Admin notification about the fallback sent to %d recipients.', count( $recipients ), 'smtp-mailer-fb' ), count( $recipients ) )
		);
		return self::result( true, count( $recipients ), '' );
	}

	/**
	 * Email addresses of all administrators (super admins in network mode).
	 *
	 * @return string[]
	 */
	public static function recipients() {
		$emails = array();
		if ( SMTP_Mailer_FB_Settings::is_network_mode() ) {
			foreach ( (array) get_super_admins() as $login ) {
				$user = get_user_by( 'login', $login );
				if ( $user ) {
					$emails[] = $user->user_email;
				}
			}
		} else {
			$users = get_users(
				array(
					'role'   => 'administrator',
					'fields' => array( 'user_email' ),
					'number' => 100,
				)
			);
			foreach ( $users as $user ) {
				$emails[] = $user->user_email;
			}
		}

		/**
		 * Filters the recipients of the fallback notification.
		 *
		 * @param string[] $emails Email addresses.
		 */
		$emails = (array) apply_filters( 'smtp_mailer_fb_notification_recipients', $emails );

		$valid = array();
		foreach ( $emails as $email ) {
			$email = SMTP_Mailer_FB_Settings::sanitize_email_value( (string) $email );
			if ( '' !== $email ) {
				$valid[ strtolower( $email ) ] = $email;
			}
		}
		return array_values( $valid );
	}

	/**
	 * Send the notification through the fallback account, one message per recipient
	 * (recipients do not see each other's addresses), in one SMTP session.
	 *
	 * @param array    $fallback   Fallback account.
	 * @param string[] $recipients Recipients.
	 * @param array    $report     Report.
	 * @param int      $suppressed Failovers suppressed since the last notification.
	 * @param int      $interval   Throttle interval in minutes.
	 * @return string Empty string on success, otherwise the error message.
	 */
	private static function send( array $fallback, array $recipients, array $report, $suppressed, $interval ) {
		$switched = function_exists( 'switch_to_locale' ) && switch_to_locale( get_locale() );
		$subject  = self::subject();
		$body     = self::body( $report, $suppressed, $interval );
		if ( $switched ) {
			restore_previous_locale();
		}

		$mailer = new SMTP_Mailer_FB_Mailer_Base( true );
		$error  = '';
		try {
			$mailer->CharSet = 'UTF-8';
			SMTP_Mailer_FB_Plugin::apply_account( $mailer, $fallback, true );
			if ( '' === $fallback['from_email'] ) {
				$mailer->setFrom( self::default_from(), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), false );
			}
			$mailer->SMTPKeepAlive = true;
			$mailer->Subject       = $subject;
			$mailer->Body          = $body;
			$mailer->isHTML( false );
			$mailer->addCustomHeader( 'Auto-Submitted', 'auto-generated' );
			$mailer->addCustomHeader( 'X-Auto-Response-Suppress', 'All' );

			foreach ( $recipients as $recipient ) {
				$mailer->clearAddresses();
				$mailer->addAddress( $recipient );
				$mailer->send();
			}
		} catch ( \Throwable $e ) {
			$error = SMTP_Mailer_FB_Settings::truncate( wp_strip_all_tags( $e->getMessage() ), 300 );
			if ( '' !== $fallback['password'] && strlen( $fallback['password'] ) >= 4 ) {
				$error = str_replace( $fallback['password'], '********', $error );
			}
		} finally {
			$mailer->smtpClose();
			$mailer->Password = '';
		}
		return $error;
	}

	/** @return string */
	private static function subject() {
		/* translators: %s: site name */
		return sprintf( __( '[%s] SMTP: the fallback account was used', 'smtp-mailer-fb' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
	}

	/**
	 * @param array $report     Report.
	 * @param int   $suppressed Suppressed failovers.
	 * @param int   $interval   Interval in minutes.
	 * @return string
	 */
	private static function body( array $report, $suppressed, $interval ) {
		$primary = isset( $report[0] ) ? $report[0] : array();
		$account = SMTP_Mailer_FB_Settings::get_account( SMTP_Mailer_FB_Settings::SLOT_PRIMARY );
		$na      = __( '(none)', 'smtp-mailer-fb' );

		$lines   = array();
		$lines[] = __( 'The primary SMTP account could not send an email. The email was delivered through the fallback SMTP account instead.', 'smtp-mailer-fb' );
		$lines[] = '';
		/* translators: %s: site URL */
		$lines[] = sprintf( __( 'Website: %s', 'smtp-mailer-fb' ), SMTP_Mailer_FB_Settings::is_network_mode() ? network_home_url() : home_url() );
		/* translators: %s: date and time */
		$lines[] = sprintf( __( 'Time: %s', 'smtp-mailer-fb' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) );
		if ( null !== $account ) {
			/* translators: 1: host, 2: port, 3: encryption */
			$lines[] = sprintf( __( 'Primary account: %1$s:%2$d (encryption: %3$s)', 'smtp-mailer-fb' ), trim( $account['host'], '[]' ), (int) $account['port'], strtoupper( $account['encryption'] ) );
		}
		$lines[] = '';
		$lines[] = __( 'Error details of the primary account', 'smtp-mailer-fb' );
		$lines[] = '----------------------------------------';
		/* translators: %s: cause */
		$lines[] = sprintf( __( 'Cause: %s', 'smtp-mailer-fb' ), ! empty( $primary['summary'] ) ? $primary['summary'] : ( ! empty( $primary['error'] ) ? $primary['error'] : $na ) );
		/* translators: %s: server response */
		$lines[] = sprintf( __( 'Server response: %s', 'smtp-mailer-fb' ), ! empty( $primary['server_reply'] ) ? $primary['server_reply'] : $na );
		/* translators: %s: hint */
		$lines[] = sprintf( __( 'What to check: %s', 'smtp-mailer-fb' ), ! empty( $primary['hint'] ) ? $primary['hint'] : $na );
		if ( ! empty( $primary['raw_error'] ) ) {
			/* translators: %s: error message */
			$lines[] = sprintf( __( 'Technical message: %s', 'smtp-mailer-fb' ), $primary['raw_error'] );
		}
		$lines[] = '';
		if ( $suppressed > 0 ) {
			/* translators: %d: count */
			$lines[] = sprintf( _n( 'Since the last notification the fallback account was used %d more time.', 'Since the last notification the fallback account was used %d more times.', $suppressed, 'smtp-mailer-fb' ), $suppressed );
		}
		if ( $interval > 0 ) {
			/* translators: %d: minutes */
			$lines[] = sprintf( _n( 'Until the problem is fixed, you will be notified at most once every %d minute.', 'Until the problem is fixed, you will be notified at most once every %d minutes.', $interval, 'smtp-mailer-fb' ), $interval );
		}
		/* translators: %s: URL */
		$lines[] = sprintf( __( 'Settings, connection test and log: %s', 'smtp-mailer-fb' ), self::settings_url() );

		return implode( "\n", $lines ) . "\n";
	}

	/** @return string */
	private static function settings_url() {
		return SMTP_Mailer_FB_Settings::is_network_mode()
			? network_admin_url( 'settings.php?page=smtp-mailer-fb' )
			: admin_url( 'options-general.php?page=smtp-mailer-fb' );
	}

	/** @return string */
	private static function default_from() {
		$host = wp_parse_url( network_home_url(), PHP_URL_HOST );
		$host = is_string( $host ) ? preg_replace( '/^www\./', '', $host ) : 'localhost';
		return 'wordpress@' . $host;
	}

	/** @return array{last_sent:int,suppressed:int} */
	private static function get_state() {
		$state = SMTP_Mailer_FB_Settings::is_network_mode() ? get_site_option( self::STATE_OPTION, array() ) : get_option( self::STATE_OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'last_sent'  => isset( $state['last_sent'] ) ? (int) $state['last_sent'] : 0,
			'suppressed' => isset( $state['suppressed'] ) ? (int) $state['suppressed'] : 0,
		);
	}

	/** @param array $state State. */
	private static function save_state( array $state ) {
		if ( SMTP_Mailer_FB_Settings::is_network_mode() ) {
			update_site_option( self::STATE_OPTION, $state );
		} elseif ( false === get_option( self::STATE_OPTION, false ) ) {
			add_option( self::STATE_OPTION, $state, '', false );
		} else {
			update_option( self::STATE_OPTION, $state, false );
		}
	}

	/**
	 * @param bool   $sent       Sent.
	 * @param int    $recipients Number of recipients.
	 * @param string $reason     Reason when not sent.
	 * @return array
	 */
	private static function result( $sent, $recipients, $reason ) {
		return array(
			'sent'       => (bool) $sent,
			'recipients' => (int) $recipients,
			'reason'     => (string) $reason,
		);
	}
}
