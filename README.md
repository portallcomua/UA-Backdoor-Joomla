# UA Backdoor Guard for Joomla

Install pkg_uabackdoor.zip from System → Install → Extensions. It installs com_uabackdoor and the system firewall plugin, then enables the plugin.

Supports Joomla 4.4/5/6 and PHP 8.1+. Features: batch file scanning, PHP-like extension and configuration inspection, database checks, Super User audit, scheduled-task inventory, protected quarantine/restore/delete, firewall log, request filtering, temporary IP rate limiting, Apache uploads hardening, and Nginx instructions.

Important: a CMS plugin cannot intercept direct requests served by Nginx/Apache without Joomla. Apache rules are written to writable directories; Nginx rules must be added to the server block by the host administrator. Findings are heuristics, not proof of compromise. Back up the site before remediation.

License GPL-2.0-or-later. Developer: https://uaserver.pp.ua
