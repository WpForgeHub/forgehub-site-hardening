<?php
/**
 * Pro Hardening Module: DISALLOW_FILE_EDIT Lock, HTTP Security Headers, and Bad Bot Blocker.
 *
 * Included only in the commercial Pro build.
 *
 * @package ForgeHub_Site_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_SH_Pro
 */
class WPFH_SH_Pro {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_SH_Pro|null
	 */
	private static $instance = null;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_SH_Pro
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor: wire Pro hardening hooks and settings UI.
	 */
	private function __construct() {
		add_action( 'wpfh_sh_render_pro_settings', array( $this, 'render_pro_settings' ), 10, 2 );
		add_action( 'wp_ajax_wpfh_sh_inspect_headers', array( $this, 'ajax_inspect_headers' ) );

		if ( defined( 'WPFH_SH_DISABLE' ) && WPFH_SH_DISABLE ) {
			return;
		}

		$settings = WPFH_SH_Settings::get_all();

		// 1. Disable Theme & Plugin File Editor (DISALLOW_FILE_EDIT + capability guard).
		if ( ! empty( $settings['disable_file_edit'] ) ) {
			if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
				// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound
				define( 'DISALLOW_FILE_EDIT', true );
			}
			add_filter( 'map_meta_cap', array( $this, 'block_file_edit_caps' ), 999, 2 );
			add_action( 'admin_menu', array( $this, 'remove_editor_submenus' ), 999 );
		}

		// 2. HTTP Security Headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
		if ( ! empty( $settings['enable_security_headers'] ) ) {
			add_filter( 'wp_headers', array( $this, 'filter_wp_headers' ), 999 );
			add_action( 'send_headers', array( $this, 'send_security_headers' ), 999 );
		}

		// 3. Bad Bot User-Agent Blocker (public frontend only; never locks out admins/CLI/cron).
		if ( ! empty( $settings['block_bad_bots'] ) ) {
			add_action( 'init', array( $this, 'maybe_block_bad_bot' ), 1 );
		}
	}

	/**
	 * Map file editing capabilities to do_not_allow so theme/plugin editors cannot be accessed.
	 *
	 * @param array  $caps Mapped primitive capabilities.
	 * @param string $cap  Requested capability.
	 * @return array
	 */
	public function block_file_edit_caps( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	/**
	 * Remove Theme File Editor and Plugin File Editor submenus from wp-admin.
	 *
	 * @return void
	 */
	public function remove_editor_submenus() {
		remove_submenu_page( 'themes.php', 'theme-editor.php' );
		remove_submenu_page( 'plugins.php', 'plugin-editor.php' );
	}

	/**
	 * Build the configured HTTP security headers array.
	 *
	 * @return array
	 */
	public function get_configured_headers() {
		$settings = WPFH_SH_Settings::get_all();
		$headers  = array();

		$xfo = isset( $settings['header_x_frame_options'] ) ? (string) $settings['header_x_frame_options'] : 'SAMEORIGIN';
		if ( in_array( $xfo, array( 'SAMEORIGIN', 'DENY' ), true ) ) {
			$headers['X-Frame-Options'] = $xfo;
		}

		if ( ! empty( $settings['header_x_content_type_options'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}

		$rp         = isset( $settings['header_referrer_policy'] ) ? (string) $settings['header_referrer_policy'] : 'strict-origin-when-cross-origin';
		$allowed_rp = array( 'strict-origin-when-cross-origin', 'no-referrer', 'same-origin', 'strict-origin' );
		if ( in_array( $rp, $allowed_rp, true ) ) {
			$headers['Referrer-Policy'] = $rp;
		}

		return $headers;
	}

	/**
	 * Attach security headers via the wp_headers filter.
	 *
	 * @param array $headers Existing HTTP headers.
	 * @return array
	 */
	public function filter_wp_headers( $headers ) {
		foreach ( $this->get_configured_headers() as $name => $value ) {
			$headers[ $name ] = $value;
		}
		return $headers;
	}

	/**
	 * Ensure security headers are emitted on frontend responses if headers are not yet sent.
	 *
	 * @return void
	 */
	public function send_security_headers() {
		if ( headers_sent() ) {
			return;
		}

		foreach ( $this->get_configured_headers() as $name => $value ) {
			header( $name . ': ' . $value );
		}
	}

	/**
	 * Parse active bad-bot User-Agent patterns into a clean array.
	 *
	 * @return array
	 */
	public function get_bad_bot_patterns() {
		$raw   = (string) WPFH_SH_Settings::get( 'bad_bot_agents' );
		$lines = preg_split( '/\r\n|\r|\n/', $raw );
		$list  = array();

		foreach ( $lines as $line ) {
			$trimmed = trim( $line );
			if ( '' !== $trimmed ) {
				$list[] = $trimmed;
			}
		}

		return $list;
	}

	/**
	 * Match a User-Agent string against configured bad-bot patterns.
	 *
	 * @param string $user_agent User-Agent string to inspect.
	 * @return string Matched pattern or empty string if allowed.
	 */
	public function match_bad_bot( $user_agent ) {
		$ua = strtolower( trim( (string) $user_agent ) );
		if ( '' === $ua ) {
			return '';
		}

		foreach ( $this->get_bad_bot_patterns() as $pattern ) {
			if ( false !== strpos( $ua, strtolower( $pattern ) ) ) {
				return $pattern;
			}
		}

		return '';
	}

	/**
	 * Block matched bad-bot User-Agents on public requests with HTTP 403 Forbidden.
	 *
	 * @return void
	 */
	public function maybe_block_bad_bot() {
		if ( is_admin() || ( defined( 'WP_CLI' ) && WP_CLI ) || ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) ) {
			return;
		}

		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return;
		}

		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] )
			? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) )
			: '';

		$matched = $this->match_bad_bot( $user_agent );
		if ( '' === $matched ) {
			return;
		}

		WPFH_SH_Settings::increment_stat( 'bots_blocked' );

		status_header( 403 );
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/plain; charset=utf-8' );
			header( 'X-Robots-Tag: noindex, nofollow' );
		}

		echo esc_html__( 'Access denied.', 'forgehub-site-hardening' );
		exit;
	}

	/**
	 * AJAX handler to inspect live HTTP security headers on the site homepage.
	 *
	 * @return void
	 */
	public function ajax_inspect_headers() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Unauthorized.', 'forgehub-site-hardening' ) ), 403 );
		}

		check_ajax_referer( 'wpfh_sh_admin_nonce', 'nonce' );

		$response = wp_remote_head(
			home_url( '/' ),
			array(
				'timeout'     => 10,
				'redirection' => 2,
				'sslverify'   => false,
			)
		);

		if ( is_wp_error( $response ) ) {
			wp_send_json_error(
				array(
					'message' => $response->get_error_message(),
				),
				500
			);
		}

		$headers = wp_remote_retrieve_headers( $response );
		$found   = array(
			'X-Frame-Options'        => isset( $headers['x-frame-options'] ) ? (string) $headers['x-frame-options'] : __( 'Not detected', 'forgehub-site-hardening' ),
			'X-Content-Type-Options' => isset( $headers['x-content-type-options'] ) ? (string) $headers['x-content-type-options'] : __( 'Not detected', 'forgehub-site-hardening' ),
			'Referrer-Policy'        => isset( $headers['referrer-policy'] ) ? (string) $headers['referrer-policy'] : __( 'Not detected', 'forgehub-site-hardening' ),
		);

		wp_send_json_success(
			array(
				'status_code' => (int) wp_remote_retrieve_response_code( $response ),
				'headers'     => $found,
			)
		);
	}

	/**
	 * Render Pro hardening controls inside the Settings form.
	 *
	 * @param array  $settings      Current settings.
	 * @param string $option_prefix Option name prefix.
	 * @return void
	 */
	public function render_pro_settings( $settings, $option_prefix ) {
		$xfo_options = WPFH_SH_Settings::get_allowed_x_frame_options();
		$rp_options  = WPFH_SH_Settings::get_allowed_referrer_policies();
		?>
		<div class="wpfh-sh-card">
			<h2><?php esc_html_e( 'Pro Hardening Controls', 'forgehub-site-hardening' ); ?></h2>
			<p class="wpfh-sh-desc">
				<?php esc_html_e( 'Advanced defense-in-depth protections: disable dashboard code editors, send browser security headers, and block malicious scanner User-Agents.', 'forgehub-site-hardening' ); ?>
			</p>

			<table class="form-table" role="presentation">
				<tbody>
					<tr>
						<th scope="row"><?php esc_html_e( 'Disable File Editor', 'forgehub-site-hardening' ); ?></th>
						<td>
							<label class="wpfh-sh-toggle">
								<input type="checkbox" name="<?php echo esc_attr( $option_prefix ); ?>[disable_file_edit]" value="1" <?php checked( ! empty( $settings['disable_file_edit'] ) ); ?> />
								<span><?php esc_html_e( 'Enforce DISALLOW_FILE_EDIT and disable Theme/Plugin File Editors in wp-admin', 'forgehub-site-hardening' ); ?></span>
							</label>
							<p class="description">
								<?php esc_html_e( 'Prevents PHP file tampering from the dashboard even if an administrator account is compromised.', 'forgehub-site-hardening' ); ?>
							</p>
						</td>
					</tr>

					<tr>
						<th scope="row"><?php esc_html_e( 'HTTP Security Headers', 'forgehub-site-hardening' ); ?></th>
						<td>
							<label class="wpfh-sh-toggle">
								<input type="checkbox" id="wpfh-sh-enable-headers" name="<?php echo esc_attr( $option_prefix ); ?>[enable_security_headers]" value="1" <?php checked( ! empty( $settings['enable_security_headers'] ) ); ?> />
								<span><?php esc_html_e( 'Emit HTTP security headers on frontend responses', 'forgehub-site-hardening' ); ?></span>
							</label>

							<div class="wpfh-sh-subfields">
								<p>
									<label for="wpfh-sh-xfo"><strong><?php esc_html_e( 'X-Frame-Options', 'forgehub-site-hardening' ); ?></strong></label><br />
									<select id="wpfh-sh-xfo" name="<?php echo esc_attr( $option_prefix ); ?>[header_x_frame_options]">
										<?php foreach ( $xfo_options as $val => $label ) : ?>
											<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $settings['header_x_frame_options'], $val ); ?>>
												<?php echo esc_html( $label ); ?>
											</option>
										<?php endforeach; ?>
									</select>
								</p>
								<p>
									<label class="wpfh-sh-toggle">
										<input type="checkbox" name="<?php echo esc_attr( $option_prefix ); ?>[header_x_content_type_options]" value="1" <?php checked( ! empty( $settings['header_x_content_type_options'] ) ); ?> />
										<span><?php esc_html_e( 'Send X-Content-Type-Options: nosniff', 'forgehub-site-hardening' ); ?></span>
									</label>
								</p>
								<p>
									<label for="wpfh-sh-rp"><strong><?php esc_html_e( 'Referrer-Policy', 'forgehub-site-hardening' ); ?></strong></label><br />
									<select id="wpfh-sh-rp" name="<?php echo esc_attr( $option_prefix ); ?>[header_referrer_policy]">
										<?php foreach ( $rp_options as $val => $label ) : ?>
											<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $settings['header_referrer_policy'], $val ); ?>>
												<?php echo esc_html( $label ); ?>
											</option>
										<?php endforeach; ?>
									</select>
								</p>
								<div class="wpfh-sh-actions-row">
									<button type="button" id="wpfh-sh-inspect-headers-btn" class="button button-secondary">
										<?php esc_html_e( 'Inspect Live Headers', 'forgehub-site-hardening' ); ?>
									</button>
									<span id="wpfh-sh-headers-status" class="wpfh-sh-inline-status" aria-live="polite"></span>
								</div>
								<div id="wpfh-sh-headers-output" class="wpfh-sh-result-box" hidden></div>
							</div>
						</td>
					</tr>

					<tr>
						<th scope="row"><?php esc_html_e( 'Bad Bot Blocker', 'forgehub-site-hardening' ); ?></th>
						<td>
							<label class="wpfh-sh-toggle">
								<input type="checkbox" id="wpfh-sh-block-bots" name="<?php echo esc_attr( $option_prefix ); ?>[block_bad_bots]" value="1" <?php checked( ! empty( $settings['block_bad_bots'] ) ); ?> />
								<span><?php esc_html_e( 'Block requests matching malicious scanner User-Agent signatures (HTTP 403)', 'forgehub-site-hardening' ); ?></span>
							</label>
							<p class="description">
								<?php esc_html_e( 'One case-insensitive substring per line. Logged-in administrators, wp-admin, WP-CLI, and WP-Cron are always exempted.', 'forgehub-site-hardening' ); ?>
							</p>
							<p>
								<textarea id="wpfh-sh-bad-bots" name="<?php echo esc_attr( $option_prefix ); ?>[bad_bot_agents]" rows="6" class="large-text code"><?php echo esc_textarea( $settings['bad_bot_agents'] ); ?></textarea>
							</p>
							<div class="wpfh-sh-actions-row">
								<button type="button" id="wpfh-sh-restore-bots-btn" class="button button-secondary">
									<?php esc_html_e( 'Restore Default Scanner List', 'forgehub-site-hardening' ); ?>
								</button>
								<span id="wpfh-sh-bots-status" class="wpfh-sh-inline-status" aria-live="polite"></span>
							</div>

							<div class="wpfh-sh-tester-row">
								<label for="wpfh-sh-ua-test-input" class="screen-reader-text"><?php esc_html_e( 'Test User-Agent string', 'forgehub-site-hardening' ); ?></label>
								<input type="text" id="wpfh-sh-ua-test-input" class="regular-text" placeholder="<?php esc_attr_e( 'e.g. sqlmap/1.7 or Mozilla/5.0', 'forgehub-site-hardening' ); ?>" />
								<button type="button" id="wpfh-sh-ua-test-btn" class="button button-secondary">
									<?php esc_html_e( 'Test User-Agent', 'forgehub-site-hardening' ); ?>
								</button>
							</div>
							<p id="wpfh-sh-ua-test-result" class="wpfh-sh-inline-status" aria-live="polite"></p>
						</td>
					</tr>
				</tbody>
			</table>
		</div>
		<?php
	}
}
