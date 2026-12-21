<?php
declare(strict_types=1);

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\CMS\Plugin\CMSPlugin;
use UAServer\Component\UABackdoor\Administrator\Model\AlertMailer;
use UAServer\Component\UABackdoor\Administrator\Model\ScannerModel;
use UAServer\Component\UABackdoor\Administrator\Model\StorageGuard;

/**
 * UA Backdoor Guard v2.1.0 — Request firewall, upload shield, self-test WAF probe, and auth monitor.
 */
final class PlgSystemUabackdoor extends CMSPlugin
{
    private const MAX_TOTAL_BYTES = 131072; // 128 KB recursive inspection cap
    private const MAX_RAW_BODY_BYTES = 65536; // 64 KB raw body cap
    private const BAN_THRESHOLD = 15;
    private const BAN_SECONDS = 900;

    /** @var array<int, string> Official Cloudflare IPv4 CIDRs */
    private const CLOUDFLARE_V4 = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    ];

    /** @var array<int, string> Safe admin components excluded from request payload blocking */
    private const ADMIN_BYPASS_OPTIONS = [
        'com_uabackdoor',
        'com_installer',
        'com_login',
        'com_cpanel',
        'com_plugins',
        'com_config',
        'com_templates',
        'com_content',
        'com_modules',
        'com_media',
        'com_menus',
        'com_languages',
        'com_cache',
        'com_checkin',
        'com_scheduler',
    ];

    /** @var array<int, string> Extensions whose raw text header is checked for <?php / SVG XSS */
    private const INSPECT_BODY_EXTS = [
        'jpg', 'jpeg', 'png', 'gif', 'bmp', 'ico', 'svg', 'txt', 'csv', 'xml', 'html', 'htm',
    ];

    public function onAfterInitialise(): void
    {
        try {
            $app = Factory::getApplication();
            $isSite = $app->isClient('site');
            $isAdmin = $app->isClient('administrator');
            $isApi = $app->isClient('api');

            if (!$isSite && !$isAdmin && !$isApi) {
                return;
            }

            $this->bootstrapModels();

            if ((int) $this->params->get('firewall', 1) === 0) {
                return;
            }

            $settings = class_exists(ScannerModel::class) ? ScannerModel::settings() : ['firewall' => 1];
            if (empty($settings['firewall'])) {
                return;
            }

            // Handle authenticated one-time harmless WAF loopback self-test probe (logs + HTTP 403, never bans IP)
            $probeHeader = (string) ($_SERVER['HTTP_X_UABG_SELFTEST_PROBE'] ?? '');
            if ($probeHeader !== '' && class_exists(StorageGuard::class)) {
                $probeState = StorageGuard::read('waf_probe', []);
                if (
                    !empty($probeState['nonce_hash']) &&
                    time() <= (int) ($probeState['expires_at'] ?? 0) &&
                    hash_equals((string) $probeState['nonce_hash'], hash('sha256', $probeHeader))
                ) {
                    StorageGuard::write('waf_probe', []);
                    $this->logAttack('[SELFTEST-WAF] Blocked harmless probe', (string) ($_SERVER['REQUEST_URI'] ?? ''), $this->clientIp());
                    $app->setHeader('status', '403', true);
                    echo 'Blocked by UA Backdoor Guard (Self-Test Probe)';
                    $app->close();
                }
            }

            $option = strtolower((string) $app->input->getCmd('option', ''));
            $identity = $app->getIdentity();
            $isSuperAdmin = $identity !== null && !$identity->guest && $identity->authorise('core.admin');

            // Never block extension installer, own component, or authenticated Super Admins working in /administrator
            if ($isAdmin) {
                if (in_array($option, self::ADMIN_BYPASS_OPTIONS, true) || $isSuperAdmin) {
                    return;
                }
            }

            $ip = $this->clientIp();
            if ($ip !== '' && !$isSuperAdmin && $this->isBanned($ip)) {
                $app->setHeader('status', '429', true);
                echo 'Temporarily blocked by UA Backdoor Guard';
                $app->close();
            }

            $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
            $decodedUri = $this->multiDecode($uri);

            if ($matched = $this->matchThreat($decodedUri, 'uri')) {
                $this->blockAndAlert('URI attack blocked', $matched, $decodedUri, $ip);
            }

            $chunks = [];
            $bytes = 0;
            $this->collectValues($_GET, $chunks, $bytes);
            $this->collectValues($_POST, $chunks, $bytes);

            // Inspect raw body only on non-multipart requests so ZIP uploads never trigger false positives
            $contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
            if (!str_contains($contentType, 'multipart/form-data')) {
                $rawBody = @file_get_contents('php://input', false, null, 0, self::MAX_RAW_BODY_BYTES);
                if (is_string($rawBody) && $rawBody !== '') {
                    $chunks[] = $rawBody;
                }
            }

            foreach ($chunks as $value) {
                $decoded = $this->multiDecode($value);
                if ($matched = $this->matchThreat($decoded, 'payload')) {
                    $this->blockAndAlert('Payload attack blocked', $matched, $decoded, $ip);
                }
            }

            // Inspect cookies strictly for high-confidence exploit signatures only
            $cookieChunks = [];
            $cookieBytes = 0;
            $this->collectValues($_COOKIE, $cookieChunks, $cookieBytes);
            foreach ($cookieChunks as $value) {
                $decoded = $this->multiDecode($value);
                if ($matched = $this->matchThreat($decoded, 'cookie')) {
                    $this->blockAndAlert('Cookie exploit blocked', $matched, $decoded, $ip);
                }
            }

            if (!$isSuperAdmin) {
                $this->inspectUploadedFiles($_FILES, $ip);
            }

            $this->maybeProtectDirs();
        } catch (\Throwable $e) {
            // Never break the Joomla site if the firewall encounters an unexpected runtime issue
            return;
        }
    }

    /**
     * Alerts Super Admins immediately when a new Super User is created or promoted.
     *
     * @param mixed $user
     * @param mixed $isNew
     * @param mixed $success
     * @param mixed $msg
     */
    public function onUserAfterSave($user, $isNew, $success, $msg): void
    {
        if (!is_array($user) || !$success || empty($user['groups']) || !in_array(8, array_map('intval', (array) $user['groups']), true)) {
            return;
        }

        $this->bootstrapModels();
        if (!class_exists(AlertMailer::class)) {
            return;
        }

        $actionLabel = $isNew ? 'Створено нового Super User' : 'Змінено права/дані Super User';
        AlertMailer::sendThreatAlert([
            'severity' => 'critical',
            'category' => 'super_user_change',
            'title' => $actionLabel,
            'location' => '#__users #' . (int) ($user['id'] ?? 0) . ' (' . (string) ($user['username'] ?? '') . ')',
            'ip' => $this->clientIp(),
            'agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? '-'),
            'rule' => 'group_id=8',
            'snippet' => 'Email: ' . (string) ($user['email'] ?? '-'),
            'action' => 'Якщо цю дію виконували не ви, негайно заблокуйте обліковий запис і змініть паролі.',
        ]);
    }

    /**
     * Tracks repeated login failures and alerts Super Admins on brute-force spikes.
     *
     * @param mixed $response
     */
    public function onUserLoginFailure($response): void
    {
        if (!is_array($response)) {
            return;
        }
        $this->bootstrapModels();
        $ip = $this->clientIp();
        if ($ip === '') {
            return;
        }

        $hits = $this->recordStrike($ip, 'login_failure');
        if ($hits === 8 && class_exists(AlertMailer::class)) {
            AlertMailer::sendThreatAlert([
                'severity' => 'high',
                'category' => 'brute_force',
                'title' => 'Зафіксовано серію невдалих входів (brute-force)',
                'location' => (string) ($_SERVER['REQUEST_URI'] ?? '/administrator/'),
                'ip' => $ip,
                'agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? '-'),
                'rule' => '8+ failed logins / 15 min',
                'snippet' => 'Username attempt: ' . mb_substr((string) ($response['username'] ?? '-'), 0, 80),
                'action' => 'Перевірте IP-адресу. При 15 спробах адреса тимчасово блокується.',
            ]);
        }
    }

    private function bootstrapModels(): void
    {
        $base = JPATH_ADMINISTRATOR . '/components/com_uabackdoor/src/Model/';
        foreach (['StorageGuard.php', 'ScannerModel.php', 'AlertMailer.php'] as $file) {
            if (is_file($base . $file)) {
                require_once $base . $file;
            }
        }
    }

    /**
     * @param mixed $node
     * @param array<int, string> $out
     */
    private function collectValues($node, array &$out, int &$bytes): void
    {
        if ($bytes >= self::MAX_TOTAL_BYTES) {
            return;
        }

        if (is_array($node)) {
            foreach ($node as $key => $val) {
                $this->collectValues((string) $key, $out, $bytes);
                $this->collectValues($val, $out, $bytes);
            }
            return;
        }

        if (is_string($node) && $node !== '') {
            $len = strlen($node);
            if ($bytes + $len > self::MAX_TOTAL_BYTES) {
                $node = substr($node, 0, self::MAX_TOTAL_BYTES - $bytes);
            }
            $out[] = $node;
            $bytes += strlen($node);
        }
    }

    private function multiDecode(string $value): string
    {
        $decoded = str_replace("\0", '', $value);
        for ($i = 0; $i < 3; $i++) {
            $next = html_entity_decode(rawurldecode($decoded), ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }
        return $decoded;
    }

    private function matchThreat(string $input, string $context): ?string
    {
        if ($context === 'cookie') {
            $patterns = [
                'eval_obfuscated' => '/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_)/i',
                'shell_exec' => '/\b(?:shell_exec|passthru|system|proc_open|popen)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'sql_union' => '/\bunion(?:\s|\/\*.*?\*\/)+(?:all(?:\s|\/\*.*?\*\/)+)?select\b/is',
                'php_open' => '/<\?php\b/i',
            ];
        } else {
            $patterns = [
                'php_tag' => '/<\?php\b/i',
                'stream_wrapper' => '/\b(?:php|phar|expect|zip):\/\//i',
                'sql_union' => '/\bunion(?:\s|\/\*.*?\*\/)+(?:all(?:\s|\/\*.*?\*\/)+)?select\b/is',
                'sql_sleep' => '/\b(?:sleep|benchmark)\s*\(\s*\d+/i',
                'auto_prepend' => '/\b(?:auto_prepend_file|auto_append_file|allow_url_include)\b/i',
                'eval_obfuscated' => '/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_)/i',
                'shell_exec' => '/\b(?:shell_exec|passthru|system|proc_open|popen)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                'traversal' => '/(?:\.\.\/){3,}|(?:\.\.\\\\){3,}/',
                'config_access' => '/(?:^|\/)configuration\.php(?:$|[?\/])/i',
            ];

            if ($context === 'uri') {
                $patterns['uri_xss'] = '/<script\b|onerror\s*=|javascript\s*:/i';
            }
        }

        foreach ($patterns as $name => $regex) {
            if (preg_match($regex, $input) === 1) {
                return $name;
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $files
     */
    private function inspectUploadedFiles(array $files, string $ip): void
    {
        foreach ($files as $entry) {
            if (!is_array($entry) || !isset($entry['name'])) {
                continue;
            }

            $names = is_array($entry['name']) ? $entry['name'] : [$entry['name']];
            $tmps = is_array($entry['tmp_name'] ?? null) ? $entry['tmp_name'] : [$entry['tmp_name'] ?? ''];

            foreach ($names as $idx => $name) {
                $cleanName = strtolower((string) $name);
                if ($cleanName === '') {
                    continue;
                }

                // Block dangerous extensions and double extensions like shell.php.jpg
                if (preg_match('/\.(?:php[0-9]*|phtml|phar|pht|phps|inc|htaccess|user\.ini)(?:\.|$)/i', $cleanName) === 1) {
                    $this->blockAndAlert('Malicious upload extension', 'upload_ext', $cleanName, $ip);
                }

                // Only inspect raw body headers on text/image extensions (never binary ZIP/DOCX/PDF)
                $ext = strtolower((string) pathinfo($cleanName, PATHINFO_EXTENSION));
                if (!in_array($ext, self::INSPECT_BODY_EXTS, true)) {
                    continue;
                }

                $tmp = (string) ($tmps[$idx] ?? '');
                if ($tmp !== '' && is_uploaded_file($tmp)) {
                    $head = (string) @file_get_contents($tmp, false, null, 0, 4096);
                    if (preg_match('/<\?php\b/i', $head) === 1 || ($ext === 'svg' && preg_match('/<script\b|\bon\w+\s*=/i', $head) === 1)) {
                        $this->blockAndAlert('Malicious upload content', 'upload_magic_bytes', $cleanName, $ip);
                    }
                }
            }
        }
    }

    private function blockAndAlert(string $type, string $rule, string $sample, string $ip): void
    {
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        $agent = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');

        $this->logAttack($type . ' (' . $rule . ')', $uri, $ip);
        if ($ip !== '') {
            $this->recordStrike($ip, 'firewall');
        }

        if (class_exists(AlertMailer::class)) {
            AlertMailer::sendThreatAlert([
                'severity' => 'critical',
                'category' => 'firewall_block',
                'title' => $type,
                'location' => mb_substr($uri, 0, 300),
                'ip' => $ip,
                'agent' => $agent,
                'rule' => $rule,
                'snippet' => mb_substr($sample, 0, 240),
                'action' => 'Запит заблоковано зі статусом 403. Перевірте логи та за потреби заблокуйте IP на рівні хостингу.',
            ]);
        }

        $app = Factory::getApplication();
        $app->setHeader('status', '403', true);
        echo 'Forbidden by UA Backdoor Guard';
        $app->close();
    }

    private function logAttack(string $type, string $uri, string $ip): void
    {
        if (!class_exists(StorageGuard::class)) {
            return;
        }

        $log = StorageGuard::read('log');
        array_unshift($log, [
            'date' => gmdate('c'),
            'type' => $type,
            'uri' => mb_substr($uri, 0, 500),
            'ip' => $ip,
        ]);
        StorageGuard::write('log', array_slice($log, 0, 200));
    }

    private function recordStrike(string $ip, string $kind): int
    {
        if (!class_exists(StorageGuard::class)) {
            return 0;
        }

        $key = 'rate_' . hash('sha256', $ip . '|' . $kind);
        $entry = StorageGuard::read($key);
        $now = time();

        if (empty($entry) || (int) ($entry['until'] ?? 0) < $now) {
            $entry = ['count' => 0, 'until' => $now + self::BAN_SECONDS, 'ban' => 0];
        }

        $entry['count'] = (int) $entry['count'] + 1;
        if ($entry['count'] >= self::BAN_THRESHOLD) {
            $entry['ban'] = $now + self::BAN_SECONDS;
        }

        StorageGuard::write($key, $entry);
        return (int) $entry['count'];
    }

    private function isBanned(string $ip): bool
    {
        if (!class_exists(StorageGuard::class)) {
            return false;
        }

        $key = 'rate_' . hash('sha256', $ip . '|firewall');
        $entry = StorageGuard::read($key);
        return !empty($entry['ban']) && (int) $entry['ban'] > time();
    }

    private function clientIp(): string
    {
        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $cf = (string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');

        if ($cf !== '' && filter_var($cf, FILTER_VALIDATE_IP) && $this->isCloudflareIp($remote)) {
            return $cf;
        }

        return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '';
    }

    private function isCloudflareIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return false;
        }

        $ipLong = ip2long($ip);
        if ($ipLong === false) {
            return false;
        }

        foreach (self::CLOUDFLARE_V4 as $cidr) {
            [$subnet, $bits] = explode('/', $cidr);
            $mask = -1 << (32 - (int) $bits);
            if (($ipLong & $mask) === (ip2long($subnet) & $mask)) {
                return true;
            }
        }

        return false;
    }

    private function maybeProtectDirs(): void
    {
        if (!class_exists(StorageGuard::class)) {
            return;
        }

        $meta = StorageGuard::read('runtime_meta');
        if (time() - (int) ($meta['dirs_protected_at'] ?? 0) < 86400) {
            return;
        }

        $dirs = [
            JPATH_ROOT . '/images',
            JPATH_ROOT . '/media',
            JPATH_ROOT . '/tmp',
            JPATH_ROOT . '/cache',
        ];
        $mark = '# UA Backdoor Guard v2: upload hardening';
        $rules = "\n{$mark}\n"
            . "<FilesMatch \"\\.(?i:php[0-9]*|phtml|phar|pht|phps|inc|ini|user\\.ini)$\">\n"
            . "<IfModule mod_authz_core.c>Require all denied</IfModule>\n"
            . "<IfModule !mod_authz_core.c>Deny from all</IfModule>\n"
            . "</FilesMatch>\n"
            . "<IfModule mod_headers.c>Header set X-Content-Type-Options \"nosniff\"</IfModule>\n";

        foreach ($dirs as $dir) {
            if (!is_dir($dir) || !is_writable($dir)) {
                continue;
            }
            $file = $dir . '/.htaccess';
            $existing = is_file($file) ? (string) @file_get_contents($file) : '';
            if (str_contains($existing, $mark)) {
                continue;
            }
            @file_put_contents($file, $existing . $rules, LOCK_EX);
        }

        $meta['dirs_protected_at'] = time();
        StorageGuard::write('runtime_meta', $meta);
    }
}
