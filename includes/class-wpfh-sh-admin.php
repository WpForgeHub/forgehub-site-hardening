<?php
/**
 * Admin Settings Page & Zero-Nag Dashboard for ForgeHub Site Hardening.
 *
 * @package ForgeHub_Site_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_SH_Admin
 */
class WPFH_SH_Admin {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_SH_Admin|null
	 */
	private static $instance = null;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_SH_Admin
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor.
	 */
	private function __construct() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
	}

	/**
	 * Register Settings submenu page.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_options_page(
			__( 'Site Hardening', 'forgehub-site-hardening' ),
			__( 'Site Hardening', 'forgehub-site-hardening' ),
			'manage_options',
			'forgehub-site-hardening',
			array( $this, 'render_page' )
		);
	}

	/**
	 * Register plugin settings group and sanitization callback.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			'wpfh_sh_settings_group',
			WPFH_SH_Settings::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( 'WPFH_SH_Settings', 'sanitize' ),
				'default'           => WPFH_SH_Settings::get_defaults(),
			)
		);
	}

	/**
	 * Enqueue admin CSS and JS on the plugin settings screen only, using filemtime() cache-busting.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( 'settings_page_forgehub-site-hardening' !== $hook ) {
			return;
		}

		$css_path = WPFH_SH_PATH . 'assets/css/admin.css';
		$css_ver  = file_exists( $css_path ) ? (string) filemtime( $css_path ) : WPFH_SH_VERSION;

		wp_enqueue_style(
			'wpfh-sh-admin',
			WPFH_SH_URL . 'assets/css/admin.css',
			array(),
			$css_ver
		);

		$js_path = WPFH_SH_PATH . 'assets/js/admin.js';
		$js_ver  = file_exists( $js_path ) ? (string) filemtime( $js_path ) : WPFH_SH_VERSION;

		wp_enqueue_script(
			'wpfh-sh-admin',
			WPFH_SH_URL . 'assets/js/admin.js',
			array(),
			$js_ver,
			true
		);

		wp_localize_script(
			'wpfh-sh-admin',
			'wpfhShAdmin',
			array(
				'ajaxUrl'      => admin_url( 'admin-ajax.php' ),
				'nonce'        => wp_create_nonce( 'wpfh_sh_admin_nonce' ),
				'isPro'        => wpfh_sh_is_pro(),
				'defaultBots'  => WPFH_SH_Settings::get_default_bad_bots(),
				'i18n'         => array(
					'checking'      => __( 'Inspecting live headers...', 'forgehub-site-hardening' ),
					'checkFailed'   => __( 'Could not inspect headers. Please try again.', 'forgehub-site-hardening' ),
					'botsRestored'  => __( 'Default scanner signatures restored. Click Save Settings to apply.', 'forgehub-site-hardening' ),
					'uaEmpty'       => __( 'Enter a User-Agent string above to test against your rules.', 'forgehub-site-hardening' ),
					'uaBlocked'     => __( 'BLOCKED — Matches rule:', 'forgehub-site-hardening' ),
					'uaAllowed'     => __( 'ALLOWED — Does not match any active bad-bot signature.', 'forgehub-site-hardening' ),
				),
			)
		);
	}

	/**
	 * Render the Settings page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$settings      = WPFH_SH_Settings::get_all();
		$stats         = WPFH_SH_Settings::get_stats();
		$is_pro        = wpfh_sh_is_pro();
		$is_bypassed   = defined( 'WPFH_SH_DISABLE' ) && WPFH_SH_DISABLE;
		$active_rules  = WPFH_SH_Settings::count_active_rules();
		$total_rules   = $is_pro ? 6 : 3;
		$option_prefix = WPFH_SH_Settings::OPTION_NAME;
		?>
		<div class="wrap wpfh-sh-wrap">
			<div class="wpfh-sh-header">
				<div>
					<h1><?php esc_html_e( 'ForgeHub Site Hardening & XML-RPC Blocker', 'forgehub-site-hardening' ); ?></h1>
					<p class="wpfh-sh-subtitle">
						<?php esc_html_e( 'Lightweight, zero-bloat security hardening for XML-RPC, version leaks, login enumeration, and Pro HTTP/bot defenses.', 'forgehub-site-hardening' ); ?>
					</p>
				</div>
				<span class="wpfh-sh-badge <?php echo $is_pro ? 'wpfh-sh-badge-pro' : 'wpfh-sh-badge-free'; ?>">
					<?php echo $is_pro ? esc_html__( 'Pro Active', 'forgehub-site-hardening' ) : esc_html__( 'Free Edition', 'forgehub-site-hardening' ); ?>
				</span>
			</div>

			<?php if ( $is_bypassed ) : ?>
				<div class="notice notice-warning">
					<p>
						<strong><?php esc_html_e( 'Emergency Bypass Active:', 'forgehub-site-hardening' ); ?></strong>
						<?php esc_html_e( 'WPFH_SH_DISABLE is defined as true in wp-config.php. All hardening rules are temporarily paused.', 'forgehub-site-hardening' ); ?>
					</p>
				</div>
			<?php endif; ?>

			<div class="wpfh-sh-kpi-grid">
				<div class="wpfh-sh-kpi-card">
					<span class="wpfh-sh-kpi-label"><?php esc_html_e( 'Protection Status', 'forgehub-site-hardening' ); ?></span>
					<span class="wpfh-sh-kpi-value <?php echo ( ! $is_bypassed && $active_rules > 0 ) ? 'is-active' : 'is-inactive'; ?>">
						<?php
						if ( $is_bypassed ) {
							esc_html_e( 'Bypassed', 'forgehub-site-hardening' );
						} elseif ( $active_rules > 0 ) {
							esc_html_e( 'Protected', 'forgehub-site-hardening' );
						} else {
							esc_html_e( 'Paused', 'forgehub-site-hardening' );
						}
						?>
					</span>
				</div>
				<div class="wpfh-sh-kpi-card">
					<span class="wpfh-sh-kpi-label"><?php esc_html_e( 'Active Rules', 'forgehub-site-hardening' ); ?></span>
					<span class="wpfh-sh-kpi-value">
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: active rule count, 2: total rule count */
								__( '%1$d / %2$d', 'forgehub-site-hardening' ),
								$active_rules,
								$total_rules
							)
						);
						?>
					</span>
				</div>
				<div class="wpfh-sh-kpi-card">
					<span class="wpfh-sh-kpi-label"><?php esc_html_e( 'XML-RPC Blocked', 'forgehub-site-hardening' ); ?></span>
					<span class="wpfh-sh-kpi-value"><?php echo esc_html( number_format_i18n( $stats['xmlrpc_blocked'] ) ); ?></span>
				</div>
				<div class="wpfh-sh-kpi-card">
					<span class="wpfh-sh-kpi-label"><?php esc_html_e( 'Bad Bots Blocked', 'forgehub-site-hardening' ); ?></span>
					<span class="wpfh-sh-kpi-value"><?php echo esc_html( number_format_i18n( $stats['bots_blocked'] ) ); ?></span>
				</div>
			</div>

			<form method="post" action="options.php">
				<?php settings_fields( 'wpfh_sh_settings_group' ); ?>

				<div class="wpfh-sh-card">
					<h2><?php esc_html_e( 'Core Hardening Rules', 'forgehub-site-hardening' ); ?></h2>
					<p class="wpfh-sh-desc">
						<?php esc_html_e( 'Enable or disable each core protection independently. Changes take effect immediately with zero frontend script overhead.', 'forgehub-site-hardening' ); ?>
					</p>

					<table class="form-table" role="presentation">
						<tbody>
							<tr>
								<th scope="row"><?php esc_html_e( 'XML-RPC Blocker', 'forgehub-site-hardening' ); ?></th>
								<td>
									<label class="wpfh-sh-toggle">
										<input type="checkbox" name="<?php echo esc_attr( $option_prefix ); ?>[block_xmlrpc]" value="1" <?php checked( ! empty( $settings['block_xmlrpc'] ) ); ?> />
										<span><?php esc_html_e( 'Disable xmlrpc.php requests, system.multicall, and X-Pingback headers (HTTP 403)', 'forgehub-site-hardening' ); ?></span>
									</label>
									<p class="description">
										<?php esc_html_e( 'Stops brute-force amplification attacks and pingback DDoS while keeping REST API and wp-admin unaffected.', 'forgehub-site-hardening' ); ?>
									</p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'RSD & WLW Links', 'forgehub-site-hardening' ); ?></th>
								<td>
									<label class="wpfh-sh-toggle">
										<input type="checkbox" name="<?php echo esc_attr( $option_prefix ); ?>[remove_rsd_wlw_links]" value="1" <?php checked( ! empty( $settings['remove_rsd_wlw_links'] ) ); ?> />
										<span><?php esc_html_e( 'Remove Really Simple Discovery (EditURI) and wlwmanifest head links', 'forgehub-site-hardening' ); ?></span>
									</label>
									<p class="description">
										<?php esc_html_e( 'Applies when XML-RPC blocking is active to keep HTML head markup clean.', 'forgehub-site-hardening' ); ?>
									</p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Generator Meta Tag', 'forgehub-site-hardening' ); ?></th>
								<td>
									<label class="wpfh-sh-toggle">
										<input type="checkbox" name="<?php echo esc_attr( $option_prefix ); ?>[remove_generator]" value="1" <?php checked( ! empty( $settings['remove_generator'] ) ); ?> />
										<span><?php esc_html_e( 'Remove generator version meta tag from HTML head and RSS/Atom feeds', 'forgehub-site-hardening' ); ?></span>
									</label>
									<p class="description">
										<?php esc_html_e( 'Prevents automated scanners from fingerprinting your exact core release version.', 'forgehub-site-hardening' ); ?>
									</p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Generic Login Errors', 'forgehub-site-hardening' ); ?></th>
								<td>
									<label class="wpfh-sh-toggle">
										<input type="checkbox" id="wpfh-sh-generic-login" name="<?php echo esc_attr( $option_prefix ); ?>[generic_login_errors]" value="1" <?php checked( ! empty( $settings['generic_login_errors'] ) ); ?> />
										<span><?php esc_html_e( 'Mask detailed login errors to prevent username enumeration', 'forgehub-site-hardening' ); ?></span>
									</label>
									<p class="description">
										<?php esc_html_e( 'Replaces specific "Unknown username" or "Incorrect password" hints with a single neutral message.', 'forgehub-site-hardening' ); ?>
									</p>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label for="wpfh-sh-login-error-msg"><?php esc_html_e( 'Generic Error Message', 'forgehub-site-hardening' ); ?></label>
								</th>
								<td>
									<input type="text" id="wpfh-sh-login-error-msg" class="regular-text" name="<?php echo esc_attr( $option_prefix ); ?>[login_error_message]" value="<?php echo esc_attr( $settings['login_error_message'] ); ?>" />
									<p class="description">
										<?php esc_html_e( 'Displayed on failed logins when Generic Login Errors is enabled.', 'forgehub-site-hardening' ); ?>
									</p>
								</td>
							</tr>
						</tbody>
					</table>
				</div>

				<?php
				/**
				 * Allow Pro module to render its additional hardening controls inside the same settings form.
				 *
				 * @param array  $settings      Current settings.
				 * @param string $option_prefix Option name prefix.
				 */
				do_action( 'wpfh_sh_render_pro_settings', $settings, $option_prefix );
				?>

				<div class="wpfh-sh-card">
					<h2><?php esc_html_e( 'Emergency Bypass Safeguard', 'forgehub-site-hardening' ); ?></h2>
					<p class="wpfh-sh-desc">
						<?php esc_html_e( 'Need to temporarily pause all hardening rules without opening the dashboard? Add this constant to wp-config.php:', 'forgehub-site-hardening' ); ?>
					</p>
					<pre class="wpfh-sh-code">define( 'WPFH_SH_DISABLE', true );</pre>
				</div>

				<?php submit_button( __( 'Save Settings', 'forgehub-site-hardening' ) ); ?>
			</form>

			<div class="wpfh-sh-footer">
				<span>
					<?php
					echo esc_html(
						sprintf(
							/* translators: %s: plugin version */
							__( 'ForgeHub Site Hardening & XML-RPC Blocker v%s — Zero external dependencies, 100%% local protection.', 'forgehub-site-hardening' ),
							WPFH_SH_VERSION
						)
					);
					?>
				</span>
				<?php if ( ! $is_pro ) : ?>
					<a href="<?php echo esc_url( wpfh_sh_get_upgrade_url() ); ?>" target="_blank" rel="noopener noreferrer">
						<?php esc_html_e( 'Optional Pro & Priority Support', 'forgehub-site-hardening' ); ?> &rarr;
					</a>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}
}
