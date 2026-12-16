# UA Backdoor Guard for Joomla

**Current package version: 1.1.1**

Install the single package archive from **System → Install → Extensions**. The package installs the administrator component `com_uabackdoor` and the system firewall plugin `plg_system_uabackdoor`, then enables the plugin.

## Requirements
- Joomla 4.4, 5.x or 6.x
- PHP 8.1+
- Administrator permission to install extensions
- Writable administrator cache directory for scan state, logs and quarantine metadata

## Included features
- Batched file scan with configurable file limits and extensions
- Heuristic inspection of PHP-like files and selected configuration files
- Read-only database content review
- Super User and scheduled-task inventory
- Quarantine, restore and permanent deletion with path validation
- Request filtering, temporary rate limiting and Apache uploads hardening
- Nginx hardening instructions (Nginx rules must be configured by the hosting administrator)

## Updates
The package manifest registers the Joomla extension update feed:
https://raw.githubusercontent.com/portallcomua/UA-Backdoor-Joomla/main/updates.xml

After a release is published, Joomla can discover package updates through **System → Update → Extensions**. The downloadable package is published in GitHub Releases.

## Important security notes
Findings are heuristic indicators, not proof of compromise. Review every finding before quarantine or deletion and create a full backup first. A Joomla extension cannot inspect or block requests served directly by Nginx/Apache before Joomla runs. Apache rules are written only to writable directories; Nginx rules require server-level configuration.

The system plugin is intentionally a Joomla-native extension. It does not load WordPress code, WordPress SDKs or WordPress updater components.

Developer: [UAServer](https://uaserver.pp.ua/)
License: GPL-2.0-or-later.
