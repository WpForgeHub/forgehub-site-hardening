<?php
/**
 * Free Core Hardening Engine: XML-RPC Blocker, Generator Removal, and Generic Login Errors.
 *
 * @package ForgeHub_Site_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_SH_Core
 */
class WPFH_SH_Core {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_SH_Core|null
	 */
	private static $instance = null;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_SH_Core
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor: register active Free hardening hooks.
	 */
	private function __construct() {
		if ( defined( 'WPFH_SH_DISABLE' ) && WPFH_SH_DISABLE ) {
			return;
		}

		$settings = WPFH_SH_Settings::get_all();

		if ( ! empty( $settings['block_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false', 999 );
			add_filter( 'xmlrpc_methods', array( $this, 'disable_xmlrpc_methods' ), 999 );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ), 999 );
			add_filter( 'pings_open', '__return_false', 999 );
			add_action( 'init', array( $this, 'maybe_block_xmlrpc_request' ), 1 );

			if ( ! empty( $settings['remove_rsd_wlw_links'] ) ) {
				remove_action( 'wp_head', 'rsd_link' );
				remove_action( 'wp_head', 'wlwmanifest_link' );
			}
		}

		if ( ! empty( $settings['remove_generator'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string', 999 );
		}

		if ( ! empty( $settings['generic_login_errors'] ) ) {
			add_filter( 'login_errors', array( $this, 'mask_login_errors' ), 999 );
		}
	}

	/**
	 * Strip all XML-RPC methods to neutralize system.multicall and pingback DDoS.
	 *
	 * @param array $methods Registered XML-RPC methods.
	 * @return array
	 */
	public function disable_xmlrpc_methods( $methods ) {
		return array();
	}

	/**
	 * Remove X-Pingback HTTP header from responses.
	 *
	 * @param array $headers HTTP response headers.
	 * @return array
	 */
	public function remove_pingback_header( $headers ) {
		if ( isset( $headers['X-Pingback'] ) ) {
			unset( $headers['X-Pingback'] );
		}
		return $headers;
	}

	/**
	 * Immediately terminate direct XML-RPC endpoint requests with HTTP 403 Forbidden.
	 *
	 * @return void
	 */
	public function maybe_block_xmlrpc_request() {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}

		WPFH_SH_Settings::increment_stat( 'xmlrpc_blocked' );

		status_header( 403 );
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/plain; charset=utf-8' );
			header( 'X-Robots-Tag: noindex, nofollow' );
		}

		echo esc_html__( 'XML-RPC services are disabled on this site.', 'forgehub-site-hardening' );
		exit;
	}

	/**
	 * Replace detailed login error messages with a generic non-enumerating message.
	 *
	 * @param string $error Existing login error HTML.
	 * @return string
	 */
	public function mask_login_errors( $error ) {
		if ( '' === trim( (string) $error ) ) {
			return $error;
		}

		$message = (string) WPFH_SH_Settings::get( 'login_error_message' );
		if ( '' === trim( $message ) ) {
			$message = __( 'Invalid login credentials. Please try again.', 'forgehub-site-hardening' );
		}

		return esc_html( $message );
	}
}
