# UA Backdoor Guard for Joomla

**Current version: 2.1.4**

Joomla security component and system firewall package. Installs `com_uabackdoor` and `plg_system_uabackdoor` together.

## Features
- Ukrainian and English interface with automatic Joomla locale selection.
- Batched file scanning, heuristic review, database inspection, administrator and scheduled-task inventory.
- Quarantine, restore and permanent deletion with path validation.
- System firewall, targeted configuration.php backup detection, escalating IP rate limiting and trusted reverse-proxy IP attribution.
- Super User change monitoring compares before/after account state and suppresses unchanged-save false positives.
- Visual self-test with safe markers and WAF verification.
- GitHub update notifications and package update feed.
- PRO licensing and checkout through the central UA Project Manager / Pay Box service.

## Requirements
- Joomla 4.4, 5.x or 6.x
- PHP 8.1+
- Administrator permission to install extensions

## Installation and updates
Install the package from **System → Install → Extensions**. Future updates are delivered through Joomla's extension update system using `updates.xml`. The installer registers the feed and associates the component, system plugin and package with it.

The GitHub Actions workflow validates PHP/XML, builds the installable package and publishes a versioned GitHub Release.

Repository: https://github.com/portallcomua/UA-Backdoor-Joomla
