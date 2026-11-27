=== ForgeHub Site Hardening & XML-RPC Blocker ===
Contributors: wpforgehub
Tags: security, hardening, xml-rpc, login security, security headers
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Block XML-RPC attacks, strip generator meta tags, and mask login error hints, with Pro file-editor lock, security headers, and bot filter.

== Description ==

**ForgeHub Site Hardening & XML-RPC Blocker** eliminates the most exploited WordPress attack surfaces in one lightweight, zero-bloat settings screen—without slowing down your site or requiring external cloud accounts.

### Key Features (Free Version)
* **One-Click XML-RPC Blocker**: Disables `xmlrpc.php` (`HTTP 403`), empties `xmlrpc_methods` to stop `system.multicall` brute-force amplification, strips `X-Pingback` headers, and removes legacy RSD (`EditURI`) and `wlwmanifest` head links.
* **Generator Meta Tag Removal**: Strips version-leaking `<meta name="generator">` tags from HTML `<head>` and RSS/Atom feeds so automated vulnerability scanners cannot fingerprint your exact core release.
* **Generic Login Error Messages**: Masks verbose login feedback ("Unknown username" vs. "Incorrect password") behind a customizable neutral message to prevent username enumeration.
* **Emergency Bypass Safeguard**: Add `define( 'WPFH_SH_DISABLE', true );` in `wp-config.php` to pause all hardening rules instantly if needed.
* **Zero External Dependencies**: 100% local protection with zero frontend JavaScript bloat and zero SaaS tracking.

### Pro Features (Separate Commercial Plugin)
Need defense-in-depth protections for client and production sites? The separate commercial Pro edition is available at [WPForgeHub](https://wpforgehub.com/product/site-hardening/) and is not bundled in this free plugin:
* **Disable Theme & Plugin File Editor (`DISALLOW_FILE_EDIT`)**: Enforces `DISALLOW_FILE_EDIT` and blocks `edit_themes`, `edit_plugins`, and `edit_files` capabilities to stop dashboard PHP tampering.
* **HTTP Security Headers**: Configurable `X-Frame-Options` (`SAMEORIGIN` / `DENY`), `X-Content-Type-Options: nosniff`, and `Referrer-Policy` headers, plus a one-click **Inspect Live Headers** diagnostic tool.
* **Bad Bot User-Agent Blocker**: Blocks known malicious vulnerability scanners (`sqlmap`, `nikto`, `acunetix`, `masscan`, `nmap`, `zgrab`, etc.) with `HTTP 403`, customizable rule list, and an interactive User-Agent tester—while always exempting logged-in administrators, `wp-admin`, WP-CLI, and WP-Cron.

== Installation ==

1. Upload the `forgehub-site-hardening` folder to the `/wp-content/plugins/` directory.
2. Activate the plugin through the **Plugins** menu.
3. Open **Settings > Site Hardening** to review active protections and customize your generic login error message.

== Frequently Asked Questions ==

= Will blocking XML-RPC break the REST API or Gutenberg block editor? =
No. XML-RPC blocking targets only legacy `xmlrpc.php` requests and pingbacks. The WordPress REST API (`/wp-json/`), Gutenberg editor, and WooCommerce APIs continue working normally.

= Can I pause all hardening rules if I lock myself out with a custom bot rule? =
Yes. Add `define( 'WPFH_SH_DISABLE', true );` to your `wp-config.php` file via FTP or hosting file manager. All hardening rules pause immediately.

= Does the Bad Bot Blocker affect search engines like Googlebot or logged-in admins? =
No. The default signature list targets strictly known vulnerability scanners (`sqlmap`, `nikto`, `nmap`, etc.) and never blocks Googlebot, Bingbot, logged-in administrators, `wp-admin`, WP-CLI, or WP-Cron.

= Does this plugin add any frontend scripts or stylesheets? =
No. All protections run server-side in PHP with zero frontend CSS or JavaScript assets.

== Screenshots ==

1. ForgeHub Site Hardening & XML-RPC Blocker settings dashboard with protection KPI cards, XML-RPC blocker, generator removal, generic login error controls, and emergency bypass instructions.

== Changelog ==

= 1.0.0 =
* Initial stable release with XML-RPC Blocker (HTTP 403 + pingback/RSD removal), Generator Meta Tag removal, Generic Login Error masking, emergency `WPFH_SH_DISABLE` bypass, and Pro `DISALLOW_FILE_EDIT` lock + HTTP Security Headers + Bad Bot User-Agent Blocker.
