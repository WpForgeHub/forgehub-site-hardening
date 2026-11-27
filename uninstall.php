<?php
/**
 * Uninstall cleanup for ForgeHub Site Hardening & XML-RPC Blocker.
 *
 * @package ForgeHub_Site_Hardening
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'wpfh_sh_settings' );
delete_option( 'wpfh_sh_stats' );
delete_option( 'wpfh_sh_review_nudge' );
