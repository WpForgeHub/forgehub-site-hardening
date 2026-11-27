<?php
/**
 * Plugin Name:       ForgeHub Site Hardening & XML-RPC Blocker
 * Plugin URI:        https://wpforgehub.com/product/site-hardening/
 * Description:       Block XML-RPC attacks, strip generator meta tags, mask login error hints, and add Pro file-editor lock, HTTP security headers, and bad bot filtering.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            WPForgeHub
 * Author URI:        https://wpforgehub.com
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       forgehub-site-hardening
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WPFH_SH_VERSION', '1.0.0' );
define( 'WPFH_SH_FILE', __FILE__ );
define( 'WPFH_SH_PATH', plugin_dir_path( __FILE__ ) );
define( 'WPFH_SH_URL', plugin_dir_url( __FILE__ ) );

// <wpfh-pro-only>
/**
 * Freemius SDK helper wrapper (included only in the Pro build).
 *
 * @return object
 */
if ( ! function_exists( 'wpfh_sh_fs' ) ) {
	function wpfh_sh_fs() {
		global $wpfh_sh_fs;

		if ( ! isset( $wpfh_sh_fs ) ) {
			$fs_config = apply_filters(
				'wpfh_sh_fs_config',
				array(
					'id'         => get_option( 'wpfh_sh_fs_id', '' ),
					'public_key' => get_option( 'wpfh_sh_fs_public_key', '' ),
				)
			);
			$force_pro = defined( 'WPFH_SH_FORCE_PRO' ) && WPFH_SH_FORCE_PRO;
			$fs_path   = WPFH_SH_PATH . 'freemius/start.php';

			if ( ! $force_pro && ! empty( $fs_config['id'] ) && ! empty( $fs_config['public_key'] ) && file_exists( $fs_path ) ) {
				require_once $fs_path;
				$wpfh_sh_fs = fs_dynamic_init(
					array(
						'id'             => (string) $fs_config['id'],
						'slug'           => 'forgehub-site-hardening',
						'type'           => 'plugin',
						'public_key'     => (string) $fs_config['public_key'],
						'is_premium'     => false,
						'has_addons'     => false,
						'has_paid_plans' => true,
						'menu'           => array(
							'slug'       => 'forgehub-site-hardening',
							'first-path' => 'options-general.php?page=forgehub-site-hardening',
							'parent'     => array(
								'slug' => 'options-general.php',
							),
						),
					)
				);
				$wpfh_sh_fs->add_action( 'after_uninstall', 'wpfh_sh_uninstall_cleanup' );
			} else {
				$wpfh_sh_fs = new class( $force_pro ) {
					private $force_pro;

					public function __construct( $force_pro = false ) {
						$this->force_pro = (bool) $force_pro;
					}

					public function can_use_premium_code() {
						if ( $this->force_pro ) {
							return true;
						}
						// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
						return (bool) apply_filters( 'fs_can_use_premium_code__forgehub-site-hardening', false );
					}

					public function is__premium_only() {
						return $this->can_use_premium_code();
					}

					public function is_plan( $plan ) {
						// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
						return (bool) apply_filters( 'fs_is_plan__forgehub-site-hardening', false, $plan );
					}

					public function get_upgrade_url() {
						return 'https://wpforgehub.com/product/site-hardening/#pricing';
					}
				};
			}
		}

		return $wpfh_sh_fs;
	}

	wpfh_sh_fs();
}

/**
 * Cleanup plugin data on uninstall (Pro build via after_uninstall hook).
 *
 * @return void
 */
function wpfh_sh_uninstall_cleanup() {
	delete_option( 'wpfh_sh_settings' );
	delete_option( 'wpfh_sh_stats' );
	delete_option( 'wpfh_sh_review_nudge' );
}
// </wpfh-pro-only>

/**
 * Return the canonical upgrade URL.
 *
 * @return string
 */
function wpfh_sh_get_upgrade_url() {
	$url = 'https://wpforgehub.com/product/site-hardening/#pricing';
	// <wpfh-pro-only>
	if ( function_exists( 'wpfh_sh_fs' ) ) {
		$url = wpfh_sh_fs()->get_upgrade_url();
	}
	// </wpfh-pro-only>
	return $url;
}

/**
 * Check whether Pro features are available and licensed.
 *
 * @return bool
 */
function wpfh_sh_is_pro() {
	$is_pro = false;
	// <wpfh-pro-only>
	$is_pro = file_exists( WPFH_SH_PATH . 'includes/pro/class-wpfh-sh-pro.php' )
		&& function_exists( 'wpfh_sh_fs' )
		&& wpfh_sh_fs()->can_use_premium_code();
	// </wpfh-pro-only>
	return $is_pro;
}

/**
 * Main Plugin Bootstrap Class.
 */
final class WPFH_Site_Hardening {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_Site_Hardening|null
	 */
	private static $instance = null;

	/**
	 * Review nudge instance.
	 *
	 * @var WPFH_Review_Nudge|null
	 */
	private $review_nudge = null;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_Site_Hardening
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
		add_action( 'plugins_loaded', array( $this, 'init' ), 5 );
		add_filter( 'plugin_action_links_' . plugin_basename( WPFH_SH_FILE ), array( $this, 'action_links' ) );
		register_activation_hook( WPFH_SH_FILE, array( $this, 'on_activate' ) );
	}

	/**
	 * Initialize default options on first activation.
	 *
	 * @return void
	 */
	public function on_activate() {
		require_once WPFH_SH_PATH . 'includes/class-wpfh-sh-settings.php';
		if ( false === get_option( WPFH_SH_Settings::OPTION_NAME, false ) ) {
			add_option( WPFH_SH_Settings::OPTION_NAME, WPFH_SH_Settings::get_defaults() );
		}
	}

	/**
	 * Initialize plugin modules.
	 *
	 * @return void
	 */
	public function init() {
		require_once WPFH_SH_PATH . 'includes/class-wpfh-review-nudge.php';
		require_once WPFH_SH_PATH . 'includes/class-wpfh-sh-settings.php';
		require_once WPFH_SH_PATH . 'includes/class-wpfh-sh-core.php';
		require_once WPFH_SH_PATH . 'includes/class-wpfh-sh-admin.php';

		$this->review_nudge = new WPFH_Review_Nudge(
			array(
				'plugin_slug'   => 'forgehub-site-hardening',
				'plugin_name'   => 'ForgeHub Site Hardening & XML-RPC Blocker',
				'option_prefix' => 'wpfh_sh',
				'github_url'    => 'https://github.com/WpForgeHub/forgehub-site-hardening',
				'min_actions'   => 5,
				'min_days'      => 7,
				'trigger_mode'  => 'or',
				'screens'       => array( 'settings_page_forgehub-site-hardening' ),
			)
		);
		$this->review_nudge->register();

		WPFH_SH_Core::get_instance();
		WPFH_SH_Admin::get_instance();

		// <wpfh-pro-only>
		if ( wpfh_sh_is_pro() ) {
			$pro_file = WPFH_SH_PATH . 'includes/pro/class-wpfh-sh-pro.php';
			if ( file_exists( $pro_file ) ) {
				require_once $pro_file;
				WPFH_SH_Pro::get_instance();
			}
		}
		// </wpfh-pro-only>
	}

	/**
	 * Return review nudge instance.
	 *
	 * @return WPFH_Review_Nudge|null
	 */
	public function get_review_nudge() {
		return $this->review_nudge;
	}

	/**
	 * Add Settings and calm Priority Support & Pro links to the Plugins screen.
	 *
	 * @param array $links Existing action links.
	 * @return array
	 */
	public function action_links( $links ) {
		$settings_url = admin_url( 'options-general.php?page=forgehub-site-hardening' );
		$custom       = array(
			'<a href="' . esc_url( $settings_url ) . '">' . esc_html__( 'Settings', 'forgehub-site-hardening' ) . '</a>',
		);

		if ( ! wpfh_sh_is_pro() ) {
			$custom[] = '<a href="' . esc_url( wpfh_sh_get_upgrade_url() ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Priority Support & Pro', 'forgehub-site-hardening' ) . '</a>';
		}

		return array_merge( $custom, $links );
	}
}

WPFH_Site_Hardening::get_instance();
