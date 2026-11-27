![ForgeHub Site Hardening & XML-RPC Blocker](assets/banner-1544x500.png)

# ForgeHub Site Hardening & XML-RPC Blocker

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![License](https://img.shields.io/badge/license-GPLv2%20or%20later-green)
![PHP](https://img.shields.io/badge/PHP-7.4%2B-777BB4)
![WordPress](https://img.shields.io/badge/WordPress-6.0%2B-21759B)
![WP.org](https://img.shields.io/badge/WP.org-Ready-21759B)
![Freemius](https://img.shields.io/badge/Pro-Freemius-orange)
![Zero Bloat](https://img.shields.io/badge/Frontend%20JS-Zero%20Bloat-10B981)
![WCAG](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA-6366F1)

Lightweight, zero-bloat security hardening for WordPress: block XML-RPC brute-force attacks, strip version-leaking generator meta tags, and mask login error hints—with Pro `DISALLOW_FILE_EDIT` file-editor lock, HTTP security headers, and bad bot User-Agent blocking.

## Free vs Pro

| Feature | Free | Pro |
| :--- | :---: | :---: |
| One-click XML-RPC Blocker (`HTTP 403` + `X-Pingback` & RSD removal) | Yes | Yes |
| Strip `<meta name="generator">` from HTML head & RSS/Atom feeds | Yes | Yes |
| Generic Login Error Messages (customizable anti-enumeration text) | Yes | Yes |
| Emergency `WPFH_SH_DISABLE` wp-config safeguard | Yes | Yes |
| Disable Theme & Plugin File Editor (`DISALLOW_FILE_EDIT` + cap lock) | — | Yes |
| HTTP Security Headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) + Live Inspector | — | Yes |
| Bad Bot User-Agent Blocker + Custom Rules + Live UA Tester | — | Yes |
| Priority Support | — | Yes |

---

## 📸 Admin Preview

<p align="center">
  <img src="assets/screenshot-1.png" alt="ForgeHub Site Hardening & XML-RPC Blocker WordPress Admin Settings" width="100%" />
</p>

## Installation

1. Download the latest `forgehub-site-hardening-free.zip` from [GitHub Releases](https://github.com/WpForgeHub/forgehub-site-hardening/releases).
2. In WordPress admin, go to **Plugins > Add New > Upload Plugin** and activate.
3. Open **Settings > Site Hardening** to configure your active protections.

## Links

- Product Page & Pro: https://wpforgehub.com/product/site-hardening/
- Support: support@wpforgehub.com

---

## 🔗 Links & Resources

- **Plugin Page:** [https://wpforgehub.com/product/site-hardening/](https://wpforgehub.com/product/site-hardening/)
- **Documentation & Help:** [wpforgehub.com/docs](https://wpforgehub.com/docs/)
- **More Free WordPress Plugins:** [wpforgehub.com](https://wpforgehub.com/#products)
