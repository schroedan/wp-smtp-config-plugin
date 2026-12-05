<?php
/**
 * SMTP error diagnostics: transcript capture (redacted), error classification
 * with actionable hints, and a step-by-step connection test.
 *
 * @package SMTP_Mailer_FB
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Collects the PHPMailer SMTP debug output (level 3) in memory.
 *
 * Redaction (defence in depth on top of PHPMailer's own hiding):
 * - everything the client sends after an AUTH command until the server answers
 *   with a final (non-334) reply,
 * - the message content (DATA ... "."),
 * - the plain password and its base64 encodings wherever they appear.
 */
final class SMTP_Mailer_FB_Transcript {

	const MAX_LINES = 150;

	/** @var string[] */
	private $lines = array();

	/** @var string[] Secrets to mask. */
	private $secrets = array();

	/** @var bool */
	private $in_auth = false;

	/** @var bool */
	private $in_data = false;

	/** @var bool */
	private $data_pending = false;

	/** @var float */
	private $start;

	/**
	 * @param string $username Username.
	 * @param string $password Password.
	 */
	public function __construct( $username = '', $password = '' ) {
		$this->start = microtime( true );
		if ( '' !== (string) $password ) {
			$password        = (string) $password;
			$this->secrets[] = $password;
			$this->secrets[] = base64_encode( $password ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			$this->secrets[] = base64_encode( "\0" . $username . "\0" . $password ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			$this->secrets[] = rtrim( base64_encode( $password ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		}
		// Longest first, so partial matches do not leave fragments.
		usort(
			$this->secrets,
			static function ( $a, $b ) {
				return strlen( $b ) - strlen( $a );
			}
		);
	}

	/**
	 * Debugoutput callback for PHPMailer/SMTP.
	 *
	 * @param string $str   Debug line.
	 * @param int    $level Debug level.
	 */
	public function capture( $str, $level = 0 ) {
		$str = rtrim( (string) $str, "\r\n" );
		if ( '' === $str ) {
			return;
		}

		if ( 0 === strpos( $str, 'CLIENT -> SERVER: ' ) ) {
			$payload = substr( $str, 18 );
			if ( $this->in_data ) {
				if ( '.' === $payload ) {
					$this->in_data = false;
					$this->add( 'CLIENT -> SERVER: [message content omitted]' );
					$this->add( 'CLIENT -> SERVER: .' );
				}
				return;
			}
			if ( $this->in_auth ) {
				$this->add( 'CLIENT -> SERVER: [credentials hidden]' );
				return;
			}
			if ( preg_match( '/^AUTH\s+(\S+)/i', $payload, $m ) ) {
				$this->in_auth = true;
				$this->add( 'CLIENT -> SERVER: AUTH ' . strtoupper( $m[1] ) . ( preg_match( '/^AUTH\s+\S+\s+\S/i', $payload ) ? ' [credentials hidden]' : '' ) );
				return;
			}
			if ( 'DATA' === strtoupper( trim( $payload ) ) ) {
				$this->data_pending = true;
			}
			$this->add( $str );
			return;
		}

		if ( 0 === strpos( $str, 'SERVER -> CLIENT: ' ) ) {
			$code = (int) substr( $str, 18, 3 );
			if ( $this->in_auth && 334 !== $code ) {
				$this->in_auth = false;
			}
			if ( $this->data_pending ) {
				$this->data_pending = false;
				$this->in_data      = ( 354 === $code );
			}
			// 334 challenges may echo encoded data; keep only the code.
			if ( 334 === $code ) {
				$str = 'SERVER -> CLIENT: 334 [challenge]';
			}
			$this->add( $str );
			return;
		}

		// Connection status / errors: one line each, without PHP file paths.
		$str = preg_replace( '/\s*\R\s*/', ' ', $str );
		$str = preg_replace( '/\s*\[[^\]]*\.php line \d+\]$/', '', $str );
		$this->add( $str );
	}

	/** @param string $line Line. */
	private function add( $line ) {
		if ( count( $this->lines ) >= self::MAX_LINES ) {
			return;
		}
		foreach ( $this->secrets as $secret ) {
			if ( strlen( $secret ) >= 4 ) {
				$line = str_replace( $secret, '********', $line );
			}
		}
		$line          = SMTP_Mailer_FB_Settings::truncate( wp_strip_all_tags( $line ), 400 );
		$this->lines[] = sprintf( '[%5.2fs] %s', microtime( true ) - $this->start, $line );
	}

	/** @return string[] */
	public function lines() {
		return $this->lines;
	}

	/** @return string */
	public function text() {
		return implode( "\n", $this->lines );
	}
}

final class SMTP_Mailer_FB_Diagnostics {

	/**
	 * Classify a failure.
	 *
	 * @param string $error      Exception / error message.
	 * @param string $transcript Redacted transcript.
	 * @param array  $account    Account.
	 * @return array{category:string,summary:string,hint:string,server_reply:string}
	 */
	public static function analyze( $error, $transcript, array $account ) {
		$text  = $error . "\n" . $transcript;
		$host  = trim( $account['host'], '[]' );
		$port  = (int) $account['port'];
		$reply = self::server_reply( $transcript );

		$category = self::classify( $text, $transcript, $reply, $account );
		$messages = self::messages( $category, $host, $port );

		return array(
			'category'     => $category,
			'summary'      => $messages[0],
			'hint'         => $messages[1],
			'server_reply' => $reply,
		);
	}

	/**
	 * Extract the most relevant server/connection error from the transcript.
	 *
	 * @param string $transcript Transcript.
	 * @return string
	 */
	public static function server_reply( $transcript ) {
		$reply      = '';
		$connection = '';
		foreach ( explode( "\n", $transcript ) as $line ) {
			$line = preg_replace( '/^\[\s*[\d.]+s\]\s*/', '', $line );
			// PHP warnings (e.g. OpenSSL errors) are the root cause of generic connect failures.
			if ( '' === $connection && preg_match( '/^Connection failed\. Error #\d+: (.+)$/', $line, $m ) ) {
				$connection = preg_replace( '/^stream_socket_(client|enable_crypto)\(\): /', '', $m[1] );
			}
			if ( preg_match( '/^SMTP ERROR: (.+)$/', $line, $m ) ) {
				$reply = $m[1];
				break; // First SMTP error is the root cause.
			}
			if ( preg_match( '/get_lines\(\): (.*timed-out.*|timelimit reached.*)$/', $line, $m ) && '' === $connection ) {
				$connection = 'Timeout: ' . $m[1];
			}
		}
		// "Failed to connect to server:  (0)" carries no information; prefer the PHP/OpenSSL message.
		if ( '' !== $connection && ( '' === $reply || preg_match( '/^Failed to connect to server:\s*\(0\)$/', $reply ) || 0 === strpos( $reply, 'Connection failed' ) ) ) {
			$reply = $connection;
		}
		return SMTP_Mailer_FB_Settings::truncate( $reply, 400 );
	}

	/**
	 * @param string $text       Error + transcript.
	 * @param string $transcript Transcript.
	 * @param string $reply      First server error.
	 * @param array  $account    Account.
	 * @return string Category.
	 */
	private static function classify( $text, $transcript, $reply, array $account ) {
		// Network level.
		if ( preg_match( '/getaddrinfo|php_network_getaddresses|Name or service not known|nodename nor servname|No such host is known|Temporary failure in name resolution|No address associated/i', $text ) ) {
			return 'dns';
		}
		if ( preg_match( '/Network is unreachable|No route to host|\((101|113|10051|10065)\)/i', $text ) ) {
			return 'unreachable';
		}
		if ( preg_match( '/Connection refused|\((111|61|10061)\)/i', $text ) ) {
			return 'refused';
		}

		// TLS / certificates.
		if ( preg_match( '/certificate has expired|certificate expired/i', $text ) ) {
			return 'cert_expired';
		}
		if ( preg_match( '/did not match expected CN|hostname mismatch|Peer certificate CN/i', $text ) ) {
			return 'cert_name';
		}
		if ( preg_match( '/self[- ]signed|unable to get local issuer|unable to verify the first certificate|unknown ca/i', $text ) ) {
			return 'cert_self_signed';
		}
		if ( preg_match( '/certificate verify failed/i', $text ) ) {
			return 'cert_generic';
		}
		if ( preg_match( '/wrong version number|unknown protocol|packet length too long|http request|record layer failure|unexpected message/i', $text ) ) {
			return 'tls_mismatch';
		}
		if ( preg_match( '/STARTTLS command failed/i', $text ) ) {
			return 'starttls_unsupported';
		}
		if ( preg_match( '/SSL operation failed|Failed to enable crypto|SSL routines|TLS/i', $reply ) || preg_match( '/Failed to enable crypto|SSL operation failed/i', $text ) ) {
			return 'tls_generic';
		}

		// Connected, but no greeting: usually STARTTLS on an implicit-TLS port.
		$opened   = false !== strpos( $transcript, 'Connection: opened' );
		$greeting = (bool) preg_match( '/SERVER -> CLIENT: \d{3}/', $transcript );
		if ( $opened && ! $greeting ) {
			return 'tls' === $account['encryption'] || 'none' === $account['encryption'] ? 'greeting_timeout' : 'no_greeting';
		}
		if ( preg_match( '/timed out|timed-out|\((110|60|10060)\)|Operation timed out/i', $text ) ) {
			return $opened ? 'server_timeout' : 'timeout';
		}

		// Authentication.
		if ( preg_match( '/\b534\b|application-specific password|app password/i', $reply ) ) {
			return 'auth_app_password';
		}
		if ( preg_match( '/must issue a STARTTLS|STARTTLS first|encryption required|\b538\b/i', $text ) ) {
			return 'auth_encryption_required';
		}
		if ( preg_match( '/No supported authentication methods found|not supported by the server/i', $text ) ) {
			return 'auth_no_methods';
		}
		if ( preg_match( '/^(AUTH|Username|Password|User & Password)[^:]* command failed/i', $reply ) || preg_match( '/\b535\b|authentication (credentials invalid|failed|unsuccessful)/i', $reply ) || preg_match( '/Could not authenticate/i', $text ) ) {
			return 'auth_failed';
		}

		// Envelope / content.
		if ( preg_match( '/relay(ing)? (access )?denied|relay not permitted|\b530\b|authentication required/i', $reply ) ) {
			return 'relay_denied';
		}
		if ( preg_match( '/\b(421|450|451|452|454)\b.*(limit|too many|rate|try again|temporar)/i', $reply ) ) {
			return 'rate_limited';
		}
		if ( 0 === stripos( $reply, 'MAIL FROM command failed' ) || preg_match( '/following From address failed|from_failed/i', $text ) ) {
			return 'sender_rejected';
		}
		if ( 0 === stripos( $reply, 'RCPT TO command failed' ) || preg_match( '/recipients failed/i', $text ) ) {
			return 'recipient_rejected';
		}
		if ( preg_match( '/^DATA( END)? command failed/i', $reply ) || preg_match( '/data not accepted/i', $text ) ) {
			return 'data_rejected';
		}
		if ( preg_match( '/Failed to connect to server/i', $text ) ) {
			return 'connect_generic';
		}
		return 'unknown';
	}

	/**
	 * Human-readable summary and hint per category.
	 *
	 * @param string $category Category.
	 * @param string $host     Host.
	 * @param int    $port     Port.
	 * @return string[] [summary, hint]
	 */
	private static function messages( $category, $host, $port ) {
		switch ( $category ) {
			case 'dns':
				return array(
					/* translators: %s: host name */
					sprintf( __( 'The host name %s could not be resolved (DNS).', 'smtp-mailer-fb' ), $host ),
					__( 'Check the spelling of the SMTP host. If it is correct, the DNS resolver of the web server may be failing.', 'smtp-mailer-fb' ),
				);
			case 'unreachable':
				return array(
					/* translators: %s: host name */
					sprintf( __( 'The host %s is not reachable (network unreachable / no route to host).', 'smtp-mailer-fb' ), $host ),
					__( 'Network or IPv6 problem on the web server. Try the IPv4 address of the server or ask your hosting provider.', 'smtp-mailer-fb' ),
				);
			case 'refused':
				return array(
					/* translators: 1: host, 2: port */
					sprintf( __( 'The connection to %1$s on port %2$d was refused.', 'smtp-mailer-fb' ), $host, $port ),
					__( 'Nothing is listening on this port or a firewall actively rejects the connection. Check the port: usually 465 for SSL/TLS, 587 for STARTTLS.', 'smtp-mailer-fb' ),
				);
			case 'timeout':
				return array(
					/* translators: 1: host, 2: port */
					sprintf( __( 'No connection to %1$s on port %2$d within the timeout.', 'smtp-mailer-fb' ), $host, $port ),
					__( 'A firewall is probably blocking the connection. Many hosting providers block outgoing connections on ports 25, 465 or 587; ask your hosting provider. Also check host and port.', 'smtp-mailer-fb' ),
				);
			case 'greeting_timeout':
				return array(
					__( 'The connection was established, but the server did not send an SMTP greeting.', 'smtp-mailer-fb' ),
					__( 'This usually happens when STARTTLS or no encryption is selected for a port that expects implicit SSL/TLS (typically 465). Select "SSL/TLS" or use port 587.', 'smtp-mailer-fb' ),
				);
			case 'no_greeting':
				return array(
					__( 'The connection was established, but the server did not send an SMTP greeting.', 'smtp-mailer-fb' ),
					__( 'The service on this port may not be an SMTP server, or it is overloaded. Check host and port.', 'smtp-mailer-fb' ),
				);
			case 'server_timeout':
				return array(
					__( 'The server stopped responding during the SMTP dialogue.', 'smtp-mailer-fb' ),
					__( 'The server is overloaded or a firewall interrupts the connection. Try a longer timeout or try again later.', 'smtp-mailer-fb' ),
				);
			case 'tls_mismatch':
				return array(
					__( 'The TLS handshake failed because the server does not speak TLS directly on this port.', 'smtp-mailer-fb' ),
					__( '"SSL/TLS" (implicit) is probably selected for a port that expects STARTTLS or no encryption (typically 587 or 25). Select "STARTTLS" or use port 465.', 'smtp-mailer-fb' ),
				);
			case 'cert_expired':
				return array(
					__( 'The TLS certificate of the server has expired.', 'smtp-mailer-fb' ),
					__( 'The operator of the mail server must renew the certificate. Until then, use another host name of the provider if available.', 'smtp-mailer-fb' ),
				);
			case 'cert_name':
				return array(
					/* translators: %s: host name */
					sprintf( __( 'The TLS certificate of the server is not valid for the host name %s.', 'smtp-mailer-fb' ), $host ),
					__( 'Use the host name the certificate was issued for (the connection test shows it), usually the official mail server name of your provider instead of your own domain or an IP address.', 'smtp-mailer-fb' ),
				);
			case 'cert_self_signed':
				return array(
					__( 'The TLS certificate of the server is self-signed or issued by an unknown certificate authority.', 'smtp-mailer-fb' ),
					__( 'Use the host name documented by your provider, which normally has a valid certificate. Disabling certificate verification is deliberately not supported because it would expose the password.', 'smtp-mailer-fb' ),
				);
			case 'cert_generic':
				return array(
					__( 'The TLS certificate of the server could not be verified.', 'smtp-mailer-fb' ),
					__( 'Check the host name and whether the CA certificates of the web server are up to date. The connection test shows details about the certificate.', 'smtp-mailer-fb' ),
				);
			case 'starttls_unsupported':
				return array(
					__( 'The server does not support STARTTLS on this port.', 'smtp-mailer-fb' ),
					__( 'Select "SSL/TLS" with port 465 or ask your provider for the correct settings.', 'smtp-mailer-fb' ),
				);
			case 'tls_generic':
				return array(
					__( 'The encrypted connection (TLS) could not be established.', 'smtp-mailer-fb' ),
					__( 'Check encryption and port. The technical details contain the OpenSSL error message.', 'smtp-mailer-fb' ),
				);
			case 'auth_app_password':
				return array(
					__( 'The server requires an app-specific password.', 'smtp-mailer-fb' ),
					__( 'Create an app password in your mail account (needed with two-factor authentication) and enter it here.', 'smtp-mailer-fb' ),
				);
			case 'auth_encryption_required':
				return array(
					__( 'The server only allows login over an encrypted connection.', 'smtp-mailer-fb' ),
					__( 'Select "STARTTLS" (port 587) or "SSL/TLS" (port 465).', 'smtp-mailer-fb' ),
				);
			case 'auth_no_methods':
				return array(
					__( 'The server offers no supported login method.', 'smtp-mailer-fb' ),
					__( 'Many servers only offer login after encryption has been established. Select "STARTTLS" or "SSL/TLS".', 'smtp-mailer-fb' ),
				);
			case 'auth_failed':
				return array(
					__( 'Login failed: the server rejected the username or password.', 'smtp-mailer-fb' ),
					__( 'Check the username (often the full email address) and the password. With two-factor authentication (e.g. Google, Microsoft 365) an app password is usually required; with Microsoft 365, SMTP AUTH must also be enabled for the mailbox.', 'smtp-mailer-fb' ),
				);
			case 'relay_denied':
				return array(
					__( 'The server refuses to accept the email (relaying denied or login required).', 'smtp-mailer-fb' ),
					__( 'Enter username and password for this account, or check that the account is allowed to send emails.', 'smtp-mailer-fb' ),
				);
			case 'rate_limited':
				return array(
					__( 'The server temporarily refuses emails (sending limit or temporary error).', 'smtp-mailer-fb' ),
					__( 'A sending limit may have been reached or the server has a temporary problem. Try again later or check the limits of your mail plan.', 'smtp-mailer-fb' ),
				);
			case 'sender_rejected':
				return array(
					__( 'The server rejected the sender address.', 'smtp-mailer-fb' ),
					__( 'Most SMTP servers only accept the address of the account (or its aliases) as sender. Adjust the From address of this account.', 'smtp-mailer-fb' ),
				);
			case 'recipient_rejected':
				return array(
					__( 'The server rejected the recipient address.', 'smtp-mailer-fb' ),
					__( 'Check the recipient address. Some servers only deliver to their own mailboxes without login.', 'smtp-mailer-fb' ),
				);
			case 'data_rejected':
				return array(
					__( 'The server rejected the message.', 'smtp-mailer-fb' ),
					__( 'Possible causes: spam filter, message too large or sending limit exceeded. See the server response.', 'smtp-mailer-fb' ),
				);
			case 'connect_generic':
				return array(
					/* translators: 1: host, 2: port */
					sprintf( __( 'Could not connect to %1$s on port %2$d.', 'smtp-mailer-fb' ), $host, $port ),
					__( 'Check host, port and encryption. Run the connection test for a step-by-step analysis.', 'smtp-mailer-fb' ),
				);
			default:
				return array(
					__( 'Sending failed.', 'smtp-mailer-fb' ),
					__( 'See the server response and the technical details. The connection test can help to narrow down the problem.', 'smtp-mailer-fb' ),
				);
		}
	}

	/* ------------------------------------------------------------------ *
	 * Connection test (no email is sent)
	 * ------------------------------------------------------------------ */

	/**
	 * Step-by-step connection test: DNS, TCP/TLS, greeting, EHLO, STARTTLS,
	 * certificate, AUTH and sender check (MAIL FROM + RSET). No message is sent.
	 *
	 * @param array $account Runtime account (with decrypted password).
	 * @return array{ok:bool,steps:array,diagnosis:array|null,transcript:string}
	 */
	public static function connection_test( array $account ) {
		self::load_phpmailer();

		$steps      = array();
		$host       = trim( $account['host'], '[]' );
		$port       = (int) $account['port'];
		$enc        = $account['encryption'];
		$transcript = new SMTP_Mailer_FB_Transcript( $account['username'], $account['password'] );
		$result     = array(
			'ok'         => false,
			'steps'      => array(),
			'diagnosis'  => null,
			'transcript' => '',
		);

		if ( ! empty( $account['password_error'] ) ) {
			$steps[] = self::step( 'fail', __( 'Password', 'smtp-mailer-fb' ), __( 'The stored password could not be decrypted. Please enter it again.', 'smtp-mailer-fb' ) );
			$result['steps'] = $steps;
			return $result;
		}

		// 1. DNS.
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
			$steps[] = self::step( 'info', __( 'DNS', 'smtp-mailer-fb' ), __( 'IP address, no DNS lookup needed.', 'smtp-mailer-fb' ) );
		} else {
			$t0   = microtime( true );
			$ipv4 = gethostbynamel( $host );
			$ipv4 = is_array( $ipv4 ) ? $ipv4 : array();
			$ipv6 = array();
			if ( function_exists( 'dns_get_record' ) ) {
				$records = @dns_get_record( $host, DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				foreach ( (array) $records as $r ) {
					if ( ! empty( $r['ipv6'] ) ) {
						$ipv6[] = $r['ipv6'];
					}
				}
			}
			$ips = array_values( array_filter( array_merge( $ipv4, $ipv6 ) ) );
			if ( empty( $ips ) ) {
				$steps[]             = self::step( 'fail', __( 'DNS', 'smtp-mailer-fb' ), sprintf( /* translators: %s: host */ __( '%s could not be resolved.', 'smtp-mailer-fb' ), $host ) );
				$result['steps']     = $steps;
				$result['diagnosis'] = self::analyze( 'php_network_getaddresses: getaddrinfo failed', '', $account );
				return $result;
			}
			$steps[] = self::step( 'ok', __( 'DNS', 'smtp-mailer-fb' ), sprintf( /* translators: 1: host, 2: IP list, 3: milliseconds */ __( '%1$s resolves to %2$s (%3$d ms).', 'smtp-mailer-fb' ), $host, implode( ', ', array_slice( $ips, 0, 6 ) ), (int) round( ( microtime( true ) - $t0 ) * 1000 ) ) );
		}

		// 2. Connect (+ implicit TLS) and greeting.
		$smtp              = new SMTP_Mailer_FB_SMTP_Probe();
		$smtp->do_debug    = PHPMailer\PHPMailer\SMTP::DEBUG_CONNECTION;
		$smtp->Debugoutput = array( $transcript, 'capture' );
		$smtp->Timeout     = (int) $account['timeout'];
		$smtp->Timelimit   = (int) $account['timeout'];
		$options           = array(
			'ssl' => array(
				'verify_peer'       => true,
				'verify_peer_name'  => true,
				'capture_peer_cert' => true,
			),
		);
		$prefix            = 'ssl' === $enc ? 'ssl://' : '';
		$t0                = microtime( true );
		$connected         = $smtp->connect( $prefix . $account['host'], $port, (int) $account['timeout'], $options );
		$ms                = (int) round( ( microtime( true ) - $t0 ) * 1000 );

		if ( ! $connected ) {
			$label = 'ssl' === $enc ? __( 'Connection and TLS handshake', 'smtp-mailer-fb' ) : __( 'Connection', 'smtp-mailer-fb' );
			$steps[] = self::step( 'fail', $label, self::server_reply( $transcript->text() ) );
			return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
		}
		$steps[] = self::step(
			'ok',
			'ssl' === $enc ? __( 'Connection and TLS handshake', 'smtp-mailer-fb' ) : __( 'Connection', 'smtp-mailer-fb' ),
			sprintf( /* translators: 1: host, 2: port, 3: ms */ __( 'Connected to %1$s:%2$d (%3$d ms).', 'smtp-mailer-fb' ), $host, $port, $ms )
		);
		$greeting = $smtp->getLastReply();
		$steps[]  = self::step( 'ok', __( 'Server greeting', 'smtp-mailer-fb' ), trim( $greeting ) );

		// 3. EHLO.
		$helo = wp_parse_url( home_url(), PHP_URL_HOST );
		$helo = $helo ? $helo : 'localhost';
		if ( ! $smtp->hello( $helo ) ) {
			$steps[] = self::step( 'fail', 'EHLO', self::server_reply( $transcript->text() ) );
			return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
		}
		$steps[] = self::step( 'ok', 'EHLO', self::capabilities( $smtp ) );

		// 4. STARTTLS.
		if ( 'tls' === $enc ) {
			if ( ! $smtp->getServerExt( 'STARTTLS' ) ) {
				$steps[] = self::step( 'fail', 'STARTTLS', __( 'The server does not offer STARTTLS.', 'smtp-mailer-fb' ) );
				return self::finish_failed( $result, $steps, $transcript, $account, $smtp, 'STARTTLS command failed' );
			}
			if ( ! $smtp->startTLS() ) {
				$steps[] = self::step( 'fail', 'STARTTLS', self::server_reply( $transcript->text() ) );
				return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
			}
			if ( ! $smtp->hello( $helo ) ) {
				$steps[] = self::step( 'fail', 'EHLO (TLS)', self::server_reply( $transcript->text() ) );
				return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
			}
			$steps[] = self::step( 'ok', 'STARTTLS', __( 'Encryption established.', 'smtp-mailer-fb' ) . ' ' . self::capabilities( $smtp ) );
		} elseif ( 'none' === $enc ) {
			$steps[] = self::step( 'warn', __( 'Encryption', 'smtp-mailer-fb' ), $smtp->getServerExt( 'STARTTLS' )
				? __( 'No encryption selected, but the server offers STARTTLS. Select "STARTTLS" so the password is not transmitted in plain text.', 'smtp-mailer-fb' )
				: __( 'The connection is not encrypted.', 'smtp-mailer-fb' ) );
		}

		// 5. Certificate.
		if ( 'none' !== $enc ) {
			$cert = self::certificate_info( $smtp->smtp_mailer_fb_peer_certificate() );
			if ( null !== $cert ) {
				$status  = $cert['days_left'] < 14 ? 'warn' : 'ok';
				$steps[] = self::step( $status, __( 'Certificate', 'smtp-mailer-fb' ), self::certificate_text( $cert ) );
			}
		}

		// 6. AUTH.
		if ( '' !== $account['username'] ) {
			if ( ! $smtp->authenticate( $account['username'], $account['password'] ) ) {
				$steps[] = self::step( 'fail', __( 'Login', 'smtp-mailer-fb' ), self::server_reply( $transcript->text() ) );
				return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
			}
			$steps[] = self::step( 'ok', __( 'Login', 'smtp-mailer-fb' ), sprintf( /* translators: %s: username */ __( 'Logged in as %s.', 'smtp-mailer-fb' ), $account['username'] ) );
		} else {
			$steps[] = self::step( 'info', __( 'Login', 'smtp-mailer-fb' ), __( 'No username configured, login skipped.', 'smtp-mailer-fb' ) );
		}

		// 7. Sender check without sending.
		$from = '' !== $account['from_email'] ? $account['from_email'] : '';
		if ( '' !== $from ) {
			if ( ! $smtp->mail( $from ) ) {
				$steps[] = self::step( 'fail', __( 'Sender address', 'smtp-mailer-fb' ), self::server_reply( $transcript->text() ) );
				return self::finish_failed( $result, $steps, $transcript, $account, $smtp );
			}
			$smtp->reset();
			$steps[] = self::step( 'ok', __( 'Sender address', 'smtp-mailer-fb' ), sprintf( /* translators: %s: email */ __( 'The server accepts %s as sender (no email was sent).', 'smtp-mailer-fb' ), $from ) );
		}

		$smtp->quit();
		$smtp->close();

		$result['ok']         = true;
		$result['steps']      = $steps;
		$result['transcript'] = $transcript->text();
		return $result;
	}

	/**
	 * @param array                      $result     Result.
	 * @param array                      $steps      Steps.
	 * @param SMTP_Mailer_FB_Transcript  $transcript Transcript.
	 * @param array                      $account    Account.
	 * @param SMTP_Mailer_FB_SMTP_Probe  $smtp       SMTP.
	 * @param string                     $error      Extra error text.
	 * @return array
	 */
	private static function finish_failed( array $result, array $steps, $transcript, array $account, $smtp, $error = '' ) {
		if ( $smtp->connected() ) {
			$smtp->quit();
		}
		$smtp->close();

		$diagnosis = self::analyze( $error, $transcript->text(), $account );

		// Make sure the failed step always says something.
		$last = count( $steps ) - 1;
		if ( $last >= 0 && '' === $steps[ $last ]['detail'] ) {
			$steps[ $last ]['detail'] = $diagnosis['summary'];
		}

		// Certificate problem: fetch the certificate without verification, for display only.
		// No credentials are sent over this connection.
		if ( 0 === strpos( $diagnosis['category'], 'cert_' ) ) {
			$cert = self::certificate_info( self::fetch_unverified_certificate( $account ) );
			if ( null !== $cert ) {
				$steps[] = self::step( 'warn', __( 'Certificate (not trusted)', 'smtp-mailer-fb' ), self::certificate_text( $cert ) );
				// Refine the diagnosis with what the certificate shows.
				$marker = '';
				if ( $cert['days_left'] < 0 ) {
					$marker = 'certificate has expired';
				} elseif ( ! self::name_matches( trim( $account['host'], '[]' ), $cert['names'] ) ) {
					$marker = 'did not match expected CN';
				} elseif ( $cert['self_signed'] ) {
					$marker = 'self-signed';
				}
				if ( '' !== $marker ) {
					$refined                   = self::analyze( $marker, '', $account );
					$refined['server_reply']   = $diagnosis['server_reply'];
					$diagnosis                 = $refined;
				}
			}
		}

		$result['steps']      = $steps;
		$result['diagnosis']  = $diagnosis;
		$result['transcript'] = $transcript->text();
		return $result;
	}

	/**
	 * Does the host match one of the certificate names (incl. wildcards)?
	 *
	 * @param string   $host  Host.
	 * @param string[] $names Certificate names.
	 * @return bool
	 */
	private static function name_matches( $host, array $names ) {
		$host = strtolower( $host );
		foreach ( $names as $name ) {
			$name = strtolower( trim( $name ) );
			if ( $name === $host ) {
				return true;
			}
			if ( 0 === strpos( $name, '*.' ) ) {
				$suffix = substr( $name, 1 );
				$prefix = substr( $host, 0, -strlen( $suffix ) );
				if ( strlen( $host ) > strlen( $suffix ) && substr( $host, -strlen( $suffix ) ) === $suffix && false === strpos( $prefix, '.' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * @param SMTP_Mailer_FB_SMTP_Probe $smtp SMTP.
	 * @return string
	 */
	private static function capabilities( $smtp ) {
		$ext   = (array) $smtp->getServerExtList();
		$parts = array();
		$parts[] = 'STARTTLS: ' . ( isset( $ext['STARTTLS'] ) ? __( 'yes', 'smtp-mailer-fb' ) : __( 'no', 'smtp-mailer-fb' ) );
		$parts[] = 'AUTH: ' . ( isset( $ext['AUTH'] ) && is_array( $ext['AUTH'] ) ? implode( ' ', $ext['AUTH'] ) : __( 'not offered', 'smtp-mailer-fb' ) );
		if ( isset( $ext['SIZE'] ) && is_string( $ext['SIZE'] ) && ctype_digit( $ext['SIZE'] ) && (int) $ext['SIZE'] > 0 ) {
			$parts[] = sprintf( /* translators: %s: size in MB */ __( 'max. size: %s MB', 'smtp-mailer-fb' ), number_format_i18n( (int) $ext['SIZE'] / 1048576, 1 ) );
		}
		return implode( ' · ', $parts );
	}

	/**
	 * @param mixed $cert OpenSSL certificate resource/object.
	 * @return array|null
	 */
	private static function certificate_info( $cert ) {
		if ( empty( $cert ) || ! function_exists( 'openssl_x509_parse' ) ) {
			return null;
		}
		$info = openssl_x509_parse( $cert );
		if ( ! is_array( $info ) ) {
			return null;
		}
		$names = array();
		if ( ! empty( $info['extensions']['subjectAltName'] ) ) {
			foreach ( explode( ',', $info['extensions']['subjectAltName'] ) as $san ) {
				$san = trim( $san );
				if ( 0 === stripos( $san, 'DNS:' ) ) {
					$names[] = substr( $san, 4 );
				}
			}
		}
		$cn = isset( $info['subject']['CN'] ) ? ( is_array( $info['subject']['CN'] ) ? implode( ', ', $info['subject']['CN'] ) : $info['subject']['CN'] ) : '';
		if ( '' !== $cn && ! in_array( $cn, $names, true ) ) {
			array_unshift( $names, $cn );
		}
		$issuer = '';
		if ( isset( $info['issuer']['O'] ) ) {
			$issuer = is_array( $info['issuer']['O'] ) ? implode( ', ', $info['issuer']['O'] ) : $info['issuer']['O'];
		} elseif ( isset( $info['issuer']['CN'] ) ) {
			$issuer = is_array( $info['issuer']['CN'] ) ? implode( ', ', $info['issuer']['CN'] ) : $info['issuer']['CN'];
		}
		$valid_to = isset( $info['validTo_time_t'] ) ? (int) $info['validTo_time_t'] : 0;
		return array(
			'names'       => array_slice( $names, 0, 8 ),
			'issuer'      => $issuer,
			'valid_to'    => $valid_to,
			'days_left'   => (int) floor( ( $valid_to - time() ) / DAY_IN_SECONDS ),
			'self_signed' => isset( $info['subject'], $info['issuer'] ) && $info['subject'] === $info['issuer'],
		);
	}

	/**
	 * @param array $cert Certificate info.
	 * @return string
	 */
	private static function certificate_text( array $cert ) {
		$text = sprintf(
			/* translators: 1: host names, 2: issuer, 3: date */
			__( 'Issued for: %1$s · Issuer: %2$s · Valid until: %3$s', 'smtp-mailer-fb' ),
			implode( ', ', $cert['names'] ),
			'' !== $cert['issuer'] ? $cert['issuer'] : '?',
			$cert['valid_to'] ? wp_date( get_option( 'date_format' ), $cert['valid_to'] ) : '?'
		);
		if ( $cert['self_signed'] ) {
			$text .= ' · ' . __( 'self-signed', 'smtp-mailer-fb' );
		}
		if ( $cert['days_left'] < 0 ) {
			$text .= ' · ' . __( 'EXPIRED', 'smtp-mailer-fb' );
		} elseif ( $cert['days_left'] < 14 ) {
			/* translators: %d: days */
			$text .= ' · ' . sprintf( __( 'expires in %d days', 'smtp-mailer-fb' ), $cert['days_left'] );
		}
		return $text;
	}

	/**
	 * Read the server certificate without verifying it (diagnostics only, no credentials sent).
	 *
	 * @param array $account Account.
	 * @return mixed|null
	 */
	private static function fetch_unverified_certificate( array $account ) {
		$smtp          = new SMTP_Mailer_FB_SMTP_Probe();
		$smtp->Timeout = (int) $account['timeout'];
		$smtp->Timelimit = (int) $account['timeout'];
		$options       = array(
			'ssl' => array(
				'verify_peer'       => false,
				'verify_peer_name'  => false,
				'allow_self_signed' => true,
				'capture_peer_cert' => true,
			),
		);
		$prefix = 'ssl' === $account['encryption'] ? 'ssl://' : '';
		$cert   = null;
		if ( $smtp->connect( $prefix . $account['host'], (int) $account['port'], (int) $account['timeout'], $options ) ) {
			if ( 'tls' === $account['encryption'] ) {
				if ( $smtp->hello( 'localhost' ) && $smtp->startTLS() ) {
					$cert = $smtp->smtp_mailer_fb_peer_certificate();
				}
			} else {
				$cert = $smtp->smtp_mailer_fb_peer_certificate();
			}
			$smtp->quit();
		}
		$smtp->close();
		return $cert;
	}

	/**
	 * @param string $status ok|fail|warn|info.
	 * @param string $label  Label.
	 * @param string $detail Detail.
	 * @return array
	 */
	private static function step( $status, $label, $detail ) {
		return array(
			'status' => $status,
			'label'  => $label,
			'detail' => SMTP_Mailer_FB_Settings::truncate( wp_strip_all_tags( (string) $detail ), 500 ),
		);
	}

	/** Load PHPMailer's SMTP class and the probe subclass. */
	public static function load_phpmailer() {
		if ( ! class_exists( 'PHPMailer\\PHPMailer\\SMTP', false ) ) {
			require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
			require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
			require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';
		}
		if ( ! class_exists( 'SMTP_Mailer_FB_SMTP_Probe', false ) ) {
			require_once SMTP_MAILER_FB_DIR . 'includes/class-smtp-mailer-fb-smtp-probe.php';
		}
	}
}
