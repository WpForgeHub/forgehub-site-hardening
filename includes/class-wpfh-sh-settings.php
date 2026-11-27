<?php
/**
 * Settings schema, defaults, sanitization, and lightweight statistics storage.
 *
 * @package ForgeHub_Site_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_SH_Settings
 */
class WPFH_SH_Settings {

	/**
	 * Option name for plugin settings.
	 */
	const OPTION_NAME = 'wpfh_sh_settings';

	/**
	 * Option name for lightweight protection counters.
	 */
	const STATS_OPTION = 'wpfh_sh_stats';

	/**
	 * Return default bad-bot User-Agent signatures (security scanners only; safe for crawlers & automation).
	 *
	 * @return string
	 */
	public static function get_default_bad_bots() {
		$agents = array(
			'sqlmap',
			'nikto',
			'acunetix',
			'masscan',
			'nmap',
			'zgrab',
			'havij',
			'dirbuster',
			'nessus',
			'gobuster',
			'feroxbuster',
			'morfeus',
			'openvas',
			'netsparker',
			'appscan',
			'webinspect',
		);

		return implode( "\n", $agents );
	}

	/**
	 * Return default plugin settings.
	 *
	 * @return array
	 */
	public static function get_defaults() {
		return array(
			// Free core rules.
			'block_xmlrpc'                   => true,
			'remove_rsd_wlw_links'           => true,
			'remove_generator'               => true,
			'generic_login_errors'           => true,
			'login_error_message'            => __( 'Invalid login credentials. Please try again.', 'forgehub-site-hardening' ),

			// Pro hardening rules (active only in Pro build).
			'disable_file_edit'              => true,
			'enable_security_headers'        => true,
			'header_x_frame_options'         => 'SAMEORIGIN',
			'header_x_content_type_options'  => true,
			'header_referrer_policy'         => 'strict-origin-when-cross-origin',
			'block_bad_bots'                 => true,
			'bad_bot_agents'                 => self::get_default_bad_bots(),
		);
	}

	/**
	 * Get merged settings array.
	 *
	 * @return array
	 */
	public static function get_all() {
		$saved = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}

		return wp_parse_args( $saved, self::get_defaults() );
	}

	/**
	 * Get a single setting value.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::get_all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Allowed X-Frame-Options header values.
	 *
	 * @return array
	 */
	public static function get_allowed_x_frame_options() {
		return array(
			'SAMEORIGIN' => __( 'SAMEORIGIN (Allow same-site iframes — Recommended)', 'forgehub-site-hardening' ),
			'DENY'       => __( 'DENY (Block all iframe embedding)', 'forgehub-site-hardening' ),
			'disabled'   => __( 'Disabled (Do not send header)', 'forgehub-site-hardening' ),
		);
	}

	/**
	 * Allowed Referrer-Policy header values.
	 *
	 * @return array
	 */
	public static function get_allowed_referrer_policies() {
		return array(
			'strict-origin-when-cross-origin' => __( 'strict-origin-when-cross-origin (Recommended)', 'forgehub-site-hardening' ),
			'no-referrer'                     => __( 'no-referrer (Maximum privacy)', 'forgehub-site-hardening' ),
			'same-origin'                     => __( 'same-origin', 'forgehub-site-hardening' ),
			'strict-origin'                   => __( 'strict-origin', 'forgehub-site-hardening' ),
			'disabled'                        => __( 'Disabled (Do not send header)', 'forgehub-site-hardening' ),
		);
	}

	/**
	 * Sanitize settings array before saving to wp_options.
	 *
	 * @param mixed $input Raw submitted settings.
	 * @return array
	 */
	public static function sanitize( $input ) {
		if ( ! is_array( $input ) ) {
			$input = array();
		}

		$existing = self::get_all();
		$defaults = self::get_defaults();

		$login_msg = isset( $input['login_error_message'] )
			? sanitize_text_field( (string) $input['login_error_message'] )
			: $defaults['login_error_message'];

		if ( '' === trim( $login_msg ) ) {
			$login_msg = $defaults['login_error_message'];
		}

		$clean = array(
			'block_xmlrpc'                   => ! empty( $input['block_xmlrpc'] ),
			'remove_rsd_wlw_links'           => ! empty( $input['remove_rsd_wlw_links'] ),
			'remove_generator'               => ! empty( $input['remove_generator'] ),
			'generic_login_errors'           => ! empty( $input['generic_login_errors'] ),
			'login_error_message'            => $login_msg,

			// Preserve existing Pro values if Free form is saved.
			'disable_file_edit'              => ! empty( $existing['disable_file_edit'] ),
			'enable_security_headers'        => ! empty( $existing['enable_security_headers'] ),
			'header_x_frame_options'         => (string) $existing['header_x_frame_options'],
			'header_x_content_type_options'  => ! empty( $existing['header_x_content_type_options'] ),
			'header_referrer_policy'         => (string) $existing['header_referrer_policy'],
			'block_bad_bots'                 => ! empty( $existing['block_bad_bots'] ),
			'bad_bot_agents'                 => (string) $existing['bad_bot_agents'],
		);

		if ( wpfh_sh_is_pro() ) {
			$clean['disable_file_edit']             = ! empty( $input['disable_file_edit'] );
			$clean['enable_security_headers']       = ! empty( $input['enable_security_headers'] );
			$clean['header_x_content_type_options'] = ! empty( $input['header_x_content_type_options'] );
			$clean['block_bad_bots']                = ! empty( $input['block_bad_bots'] );

			$allowed_xfo = array_keys( self::get_allowed_x_frame_options() );
			$xfo_raw     = isset( $input['header_x_frame_options'] ) ? sanitize_text_field( (string) $input['header_x_frame_options'] ) : 'SAMEORIGIN';
			$clean['header_x_frame_options'] = in_array( $xfo_raw, $allowed_xfo, true ) ? $xfo_raw : 'SAMEORIGIN';

			$allowed_rp = array_keys( self::get_allowed_referrer_policies() );
			$rp_raw     = isset( $input['header_referrer_policy'] ) ? sanitize_text_field( (string) $input['header_referrer_policy'] ) : 'strict-origin-when-cross-origin';
			$clean['header_referrer_policy'] = in_array( $rp_raw, $allowed_rp, true ) ? $rp_raw : 'strict-origin-when-cross-origin';

			if ( isset( $input['bad_bot_agents'] ) ) {
				$raw_lines  = preg_split( '/\r\n|\r|\n/', (string) $input['bad_bot_agents'] );
				$clean_list = array();
				foreach ( $raw_lines as $line ) {
					$item = sanitize_text_field( trim( $line ) );
					if ( '' !== $item && strlen( $item ) <= 100 ) {
						$clean_list[] = $item;
					}
				}
				$clean_list              = array_values( array_unique( $clean_list ) );
				$clean['bad_bot_agents'] = implode( "\n", $clean_list );
			}
		}

		// Record a value-moment action when administrator saves hardening settings.
		$plugin = WPFH_Site_Hardening::get_instance();
		if ( $plugin && $plugin->get_review_nudge() ) {
			$plugin->get_review_nudge()->record_success( 1 );
		}

		return $clean;
	}

	/**
	 * Read lightweight protection statistics.
	 *
	 * @return array
	 */
	public static function get_stats() {
		$raw = get_option( self::STATS_OPTION, array() );
		if ( ! is_array( $raw ) ) {
			$raw = array();
		}

		return array(
			'xmlrpc_blocked' => isset( $raw['xmlrpc_blocked'] ) ? (int) $raw['xmlrpc_blocked'] : 0,
			'bots_blocked'   => isset( $raw['bots_blocked'] ) ? (int) $raw['bots_blocked'] : 0,
			'last_blocked'   => isset( $raw['last_blocked'] ) ? sanitize_text_field( (string) $raw['last_blocked'] ) : '',
		);
	}

	/**
	 * Increment a protection statistic counter.
	 *
	 * @param string $key Counter key ('xmlrpc_blocked' or 'bots_blocked').
	 * @return void
	 */
	public static function increment_stat( $key ) {
		if ( ! in_array( $key, array( 'xmlrpc_blocked', 'bots_blocked' ), true ) ) {
			return;
		}

		$stats                 = self::get_stats();
		$stats[ $key ]         = isset( $stats[ $key ] ) ? (int) $stats[ $key ] + 1 : 1;
		$stats['last_blocked'] = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
		update_option( self::STATS_OPTION, $stats, false );
	}

	/**
	 * Count how many hardening rules are currently active.
	 *
	 * @return int
	 */
	public static function count_active_rules() {
		if ( defined( 'WPFH_SH_DISABLE' ) && WPFH_SH_DISABLE ) {
			return 0;
		}

		$settings = self::get_all();
		$count    = 0;

		if ( ! empty( $settings['block_xmlrpc'] ) ) {
			++$count;
		}
		if ( ! empty( $settings['remove_generator'] ) ) {
			++$count;
		}
		if ( ! empty( $settings['generic_login_errors'] ) ) {
			++$count;
		}

		if ( wpfh_sh_is_pro() ) {
			if ( ! empty( $settings['disable_file_edit'] ) ) {
				++$count;
			}
			if ( ! empty( $settings['enable_security_headers'] ) ) {
				++$count;
			}
			if ( ! empty( $settings['block_bad_bots'] ) ) {
				++$count;
			}
		}

		return $count;
	}
}
