<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;

/**
 * Hardened Joomla file & database backdoor scanner (v2.0.0).
 */
final class ScannerModel
{
    private const PROTECTED_CORE_PATHS = [
        'configuration.php',
        'index.php',
        'administrator/index.php',
        'includes/defines.php',
        'includes/framework.php',
        'administrator/includes/defines.php',
        'administrator/includes/framework.php',
    ];

    /** @return array<string, mixed> */
    public static function state(): array
    {
        return StorageGuard::read('state');
    }

    /** @return array<string, mixed> */
    public static function report(): array
    {
        return StorageGuard::read('report');
    }

    /** @return array<int, array<string, string>> */
    public static function log(): array
    {
        return StorageGuard::read('log');
    }

    /** @return array<string, mixed> */
    public static function settings(): array
    {
        return array_merge([
            'batch_size' => 150,
            'file_limit' => 50000,
            'extensions' => 'php,php3,php4,php5,php7,php8,phtml,phar,pht,phps,inc,svg,suspected',
            'exclude_dirs' => 'administrator/cache/com_uabackdoor',
            'firewall' => 1,
            'schedule' => 'off',
            'email' => '',
            'email_alerts' => 1,
            'notify_super_admins' => 1,
            'telegram_token' => '',
            'telegram_chat' => '',
        ], StorageGuard::read('settings'));
    }

    /** @param array<string, mixed> $input */
    public static function saveSettings(array $input): void
    {
        $s = self::settings();
        $s['batch_size'] = max(25, min(250, (int) ($input['batch_size'] ?? 150)));
        $s['file_limit'] = max(500, min(250000, (int) ($input['file_limit'] ?? 50000)));
        $s['extensions'] = preg_replace('/[^a-z0-9,]/i', '', (string) ($input['extensions'] ?? '')) ?: 'php,phtml,phar,inc';
        $s['exclude_dirs'] = preg_replace('/[^a-z0-9,_\/-]/i', '', (string) ($input['exclude_dirs'] ?? '')) ?? '';
        $s['firewall'] = empty($input['firewall']) ? 0 : 1;
        $s['email_alerts'] = empty($input['email_alerts']) ? 0 : 1;
        $s['notify_super_admins'] = empty($input['notify_super_admins']) ? 0 : 1;
        $s['schedule'] = in_array($input['schedule'] ?? 'off', ['off', 'daily', 'weekly'], true)
            ? (string) $input['schedule']
            : 'off';

        $email = trim((string) ($input['email'] ?? ''));
        $s['email'] = ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL)) ? $email : '';

        StorageGuard::write('settings', $s);
    }

    /** @return array{running: bool, total: int} */
    public static function start(): array
    {
        $s = self::settings();
        $queuePath = StorageGuard::dir() . '/queue.jsonl';
        $fh = fopen($queuePath, 'wb');
        if ($fh === false) {
            throw new \RuntimeException('Cannot create scan queue.');
        }

        $root = realpath(JPATH_ROOT);
        if ($root === false) {
            fclose($fh);
            throw new \RuntimeException('Invalid Joomla root path.');
        }

        $ext = array_filter(array_map('strtolower', explode(',', (string) $s['extensions'])));
        $exclude = array_filter(array_map('trim', explode(',', (string) $s['exclude_dirs'])));
        $seen = [];
        $count = 0;

        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::LEAVES_ONLY
        );

        foreach ($it as $file) {
            if (!$file->isFile() || $file->isLink()) {
                continue;
            }

            $real = realpath($file->getPathname());
            if ($real === false || !str_starts_with($real, $root . DIRECTORY_SEPARATOR)) {
                continue;
            }

            $rel = ltrim(str_replace('\\', '/', substr($real, strlen($root))), '/');

            // Never scan own component/plugin files
            if (
                str_starts_with($rel, 'administrator/components/com_uabackdoor/')
                || str_starts_with($rel, 'plugins/system/uabackdoor/')
            ) {
                continue;
            }

            $skip = false;
            foreach ($exclude as $prefix) {
                $norm = trim(str_replace('\\', '/', $prefix), '/');
                if ($norm !== '' && ($rel === $norm || str_starts_with($rel, $norm . '/'))) {
                    $skip = true;
                    break;
                }
            }
            if ($skip) {
                continue;
            }

            $base = strtolower(basename($real));
            $fileExt = strtolower(pathinfo($base, PATHINFO_EXTENSION));
            if (!in_array($fileExt, $ext, true) && !in_array($base, ['.htaccess', '.user.ini', 'php.ini'], true)) {
                continue;
            }

            if (isset($seen[$real])) {
                continue;
            }

            $seen[$real] = true;
            fwrite($fh, $real . "\n");
            if (++$count >= (int) $s['file_limit']) {
                break;
            }
        }

        fclose($fh);

        StorageGuard::write('report', [
            'scanned' => 0,
            'findings' => [],
            'database' => [],
            'users' => [],
            'tasks' => [],
            'finished_at' => null,
        ]);

        StorageGuard::write('state', [
            'running' => true,
            'offset' => 0,
            'byte_offset' => 0,
            'total' => $count,
            'updated' => time(),
        ]);

        return ['running' => true, 'total' => $count];
    }

    /** @return array<string, mixed> */
    public static function batch(int $size): array
    {
        $st = self::state();
        if (empty($st['running'])) {
            return ['running' => false, 'offset' => (int) ($st['offset'] ?? 0), 'total' => (int) ($st['total'] ?? 0)];
        }

        $queuePath = StorageGuard::dir() . '/queue.jsonl';
        if (!is_file($queuePath) || time() - (int) ($st['updated'] ?? 0) > 600) {
            self::stop();
            return ['running' => false, 'error' => 'Queue missing or timed out'];
        }

        $fh = fopen($queuePath, 'rb');
        if ($fh === false) {
            self::stop();
            return ['running' => false, 'error' => 'Unable to open queue'];
        }

        // O(1) seek using saved byte offset instead of re-reading from line 0
        fseek($fh, (int) ($st['byte_offset'] ?? 0));

        $report = self::report();
        $root = realpath(JPATH_ROOT);
        $limit = max(25, min(250, $size));
        $done = 0;

        while ($done < $limit && !feof($fh)) {
            $line = trim((string) fgets($fh));
            if ($line === '') {
                break;
            }

            $done++;
            $real = realpath($line);
            if ($root !== false && $real !== false && str_starts_with($real, $root . DIRECTORY_SEPARATOR) && is_file($real)) {
                $report['scanned'] = (int) ($report['scanned'] ?? 0) + 1;
                $hits = self::inspectSingleFile($real);
                if ($hits) {
                    $report['findings'] = array_merge($report['findings'] ?? [], $hits);
                }
            }
        }

        $st['offset'] = (int) ($st['offset'] ?? 0) + $done;
        $st['byte_offset'] = (int) ftell($fh);
        $st['updated'] = time();
        $finished = feof($fh) || $st['offset'] >= (int) ($st['total'] ?? 0);
        fclose($fh);

        if ($finished) {
            $st['running'] = false;
            @unlink($queuePath);
            $report['database'] = self::scanDatabase();
            $report['users'] = self::scanUsers();
            $report['tasks'] = self::scanTasks();
            $report['finished_at'] = gmdate('c');

            $totalThreats = count($report['findings'] ?? []) + count($report['database'] ?? []);
            if ($totalThreats > 0) {
                AlertMailer::sendThreatAlert([
                    'severity' => 'critical',
                    'category' => 'scan_findings',
                    'title' => sprintf('Сканування виявило потенційних загроз: %d', $totalThreats),
                    'location' => sprintf('Файлів: %d · БД: %d', count($report['findings'] ?? []), count($report['database'] ?? [])),
                    'ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? 'CLI/Scheduler'),
                    'rule' => 'full_scan_completed',
                    'snippet' => 'Перевірено файлів: ' . (int) ($report['scanned'] ?? 0),
                    'action' => 'Відкрийте звіт сканера та перемістіть підтверджені загрози в карантин.',
                ]);
            }
        }

        StorageGuard::write('state', $st);
        StorageGuard::write('report', $report);

        return [
            'running' => !empty($st['running']),
            'offset' => $st['offset'],
            'total' => (int) ($st['total'] ?? 0),
        ];
    }

    public static function stop(): void
    {
        $st = self::state();
        $st['running'] = false;
        $st['stopped'] = true;
        $st['updated'] = time();
        StorageGuard::write('state', $st);
        @unlink(StorageGuard::dir() . '/queue.jsonl');
    }

    /** @return array<int, array<string, mixed>> */
    public static function inspectSingleFile(string $path): array
    {
        $real = realpath($path);
        $root = realpath(JPATH_ROOT);
        if ($real === false || $root === false || !str_starts_with($real, $root . DIRECTORY_SEPARATOR)) {
            return [];
        }

        $size = (int) (@filesize($real) ?: 0);
        if ($size === 0 || $size > 4194304) {
            return [];
        }

        $body = (string) @file_get_contents($real);
        $name = strtolower(basename($real));
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        $rel = ltrim(str_replace('\\', '/', substr($real, strlen($root))), '/');

        $hits = [];

        if (str_contains($body, SelfTestModel::FILE_SIGNATURE)) {
            $hits[] = 'self-test marker';
        }

        $patterns = [
            'eval-decoder' => '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)/i',
            'assert-input' => '/\bassert\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
            'shell-input' => '/\b(?:shell_exec|passthru|proc_open|system|popen)\s*\(\s*\$_/i',
            'auto-prepend' => '/\bauto_prepend_file\s*=/i',
            'handler-hijack' => '/AddType\s+application\/x-httpd-php/i',
            'short-webshell' => '/<\?php.{0,120}\$_(?:GET|POST|REQUEST|COOKIE)/is',
        ];

        if ($ext === 'svg') {
            $patterns['svg-xss'] = '/<script\b|\bon(?:load|error|mouseover)\s*=|javascript\s*:/i';
        }

        foreach ($patterns as $label => $regex) {
            if (preg_match($regex, $body) === 1) {
                $hits[] = $label;
            }
        }

        if (!$hits) {
            return [];
        }

        $safeToQuarantine = !in_array(strtolower($rel), self::PROTECTED_CORE_PATHS, true);

        return [[
            'severity' => str_contains(implode(',', $hits), 'self-test') ? 'medium' : 'critical',
            'path' => $rel,
            'message' => implode(', ', $hits),
            'absolute' => $real,
            'quarantinable' => $safeToQuarantine,
        ]];
    }

    /** @return array<int, string> */
    public static function scanDatabase(bool $includeTrashedSelfTest = false): array
    {
        $db = Factory::getDbo();
        $out = [];
        $jobs = [
            '#__content' => ['pk' => 'id', 'cols' => ['title', 'introtext', 'fulltext']],
            '#__modules' => ['pk' => 'id', 'cols' => ['title', 'content', 'params']],
            '#__menu' => ['pk' => 'id', 'cols' => ['title', 'link', 'params']],
            '#__fields_values' => ['pk' => 'item_id', 'cols' => ['value']],
            '#__extensions' => ['pk' => 'extension_id', 'cols' => ['params', 'manifest_cache']],
            '#__template_styles' => ['pk' => 'id', 'cols' => ['params']],
            '#__redirect_links' => ['pk' => 'id', 'cols' => ['old_url', 'new_url']],
            '#__banners' => ['pk' => 'id', 'cols' => ['custombannercode', 'clickurl']],
        ];

        $regex = '/<script\b[^>]*>.*(?:eval\s*\(|atob\s*\(|fromCharCode)|'
            . '<iframe\b[^>]*src\s*=\s*[\'"]?(?:javascript:|data:)|'
            . '\bon(?:error|load)\s*=\s*[\'"]?\s*(?:javascript:|eval\s*\()|'
            . '<\?php\s*(?:eval|assert|system|shell_exec)|'
            . 'http-equiv\s*=\s*[\'"]?refresh/is';

        foreach ($jobs as $table => $spec) {
            try {
                $select = array_merge([$spec['pk']], $spec['cols']);
                $query = $db->getQuery(true)
                    ->select($db->quoteName($select))
                    ->from($db->quoteName($table))
                    ->order($db->quoteName($spec['pk']) . ($includeTrashedSelfTest ? ' DESC' : ' ASC'));

                $rows = $db->setQuery($query, 0, 2000)->loadAssocList() ?: [];
                foreach ($rows as $row) {
                    $id = (int) ($row[$spec['pk']] ?? 0);
                    $combined = '';
                    foreach ($spec['cols'] as $col) {
                        $combined .= ' ' . (string) ($row[$col] ?? '');
                    }

                    if ($includeTrashedSelfTest && str_contains($combined, SelfTestModel::DB_SIGNATURE)) {
                        $out[] = $table . ' #' . $id . ' self-test marker detected';
                        continue;
                    }

                    if (preg_match($regex, $combined) === 1) {
                        $out[] = $table . ' #' . $id . ' suspicious markup';
                        if (count($out) >= 150) {
                            return $out;
                        }
                    }
                }
            } catch (\Throwable $e) {
                continue;
            }
        }

        return $out;
    }

    /** @return array<int, string> */
    public static function scanUsers(): array
    {
        $db = Factory::getDbo();
        $q = $db->getQuery(true)
            ->select('u.id, u.username, u.email, u.block, u.registerDate')
            ->from($db->quoteName('#__users', 'u'))
            ->join('INNER', $db->quoteName('#__user_usergroup_map', 'm') . ' ON m.user_id = u.id')
            ->where('m.group_id = 8')
            ->order('u.registerDate DESC');
        $rows = $db->setQuery($q, 0, 500)->loadAssocList() ?: [];
        $out = [];
        foreach ($rows as $r) {
            $state = !empty($r['block']) ? 'blocked' : 'active';
            $out[] = sprintf('Super User #%d · %s · %s · %s · %s', (int) $r['id'], $r['username'], $r['email'], $state, $r['registerDate']);
        }
        return $out;
    }

    /** @return array<int, string> */
    public static function scanTasks(): array
    {
        try {
            $db = Factory::getDbo();
            $q = $db->getQuery(true)
                ->select('id, title, type, state')
                ->from($db->quoteName('#__scheduler_tasks'))
                ->order('id DESC');
            $rows = $db->setQuery($q, 0, 200)->loadAssocList() ?: [];
            $out = [];
            foreach ($rows as $r) {
                $out[] = sprintf('Task #%d · %s · %s', (int) $r['id'], $r['type'], $r['title']);
            }
            return $out;
        } catch (\Throwable $e) {
            return ['Scheduler not available on this Joomla version'];
        }
    }

    /** @return array<int, array<string, mixed>> */
    public static function quarantineList(): array
    {
        $out = [];
        $dir = StorageGuard::dir() . '/quarantine';
        foreach (glob($dir . '/*.json') ?: [] as $metaFile) {
            $meta = json_decode((string) @file_get_contents($metaFile), true);
            if (!is_array($meta)) {
                continue;
            }
            $id = basename($metaFile, '.json');
            $bin = $dir . '/' . $id . '.bin';
            $preview = '';
            if (is_file($bin) && is_readable($bin)) {
                $fh = fopen($bin, 'rb');
                if ($fh !== false) {
                    $preview = (string) fread($fh, 400);
                    fclose($fh);
                }
            }
            $out[] = [
                'id' => $id,
                'path' => (string) ($meta['path'] ?? ''),
                'date' => (string) ($meta['date'] ?? ''),
                'sha256' => (string) ($meta['sha256'] ?? ''),
                'size' => is_file($bin) ? (int) filesize($bin) : 0,
                'preview' => mb_convert_encoding($preview, 'UTF-8', 'UTF-8'),
            ];
        }
        return $out;
    }

    public static function quarantine(string $path): void
    {
        $root = realpath(JPATH_ROOT);
        $real = realpath($path);
        if ($root === false || $real === false || !str_starts_with($real, $root . DIRECTORY_SEPARATOR) || !is_file($real) || is_link($path)) {
            throw new \RuntimeException('Invalid or unsafe path.');
        }

        $rel = ltrim(str_replace('\\', '/', substr($real, strlen($root))), '/');
        if (in_array(strtolower($rel), self::PROTECTED_CORE_PATHS, true)) {
            throw new \RuntimeException('Core Joomla file cannot be quarantined.');
        }

        $dir = StorageGuard::dir() . '/quarantine';
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        $id = gmdate('YmdHis') . '-' . bin2hex(random_bytes(4));
        $sha256 = (string) hash_file('sha256', $real);

        if (!rename($real, $dir . '/' . $id . '.bin')) {
            throw new \RuntimeException('Failed to move file to quarantine.');
        }

        $meta = json_encode(['path' => $real, 'rel' => $rel, 'date' => gmdate('c'), 'sha256' => $sha256]);
        if (file_put_contents($dir . '/' . $id . '.json', (string) $meta, LOCK_EX) === false) {
            @rename($dir . '/' . $id . '.bin', $real);
            throw new \RuntimeException('Metadata write failed; file restored.');
        }
    }

    public static function restore(string $id): void
    {
        if (preg_match('/^[a-zA-Z0-9-]+$/', $id) !== 1) {
            throw new \RuntimeException('Invalid quarantine ID.');
        }

        $dir = StorageGuard::dir() . '/quarantine';
        $meta = json_decode((string) @file_get_contents($dir . '/' . $id . '.json'), true);
        $bin = $dir . '/' . $id . '.bin';
        $root = realpath(JPATH_ROOT);
        $target = (string) ($meta['path'] ?? '');

        if ($root === false || $target === '' || !str_starts_with($target, $root . DIRECTORY_SEPARATOR) || !is_file($bin) || file_exists($target)) {
            throw new \RuntimeException('Restore validation failed.');
        }

        if (!empty($meta['sha256']) && !hash_equals((string) $meta['sha256'], (string) hash_file('sha256', $bin))) {
            throw new \RuntimeException('Quarantine file integrity check failed.');
        }

        if (!rename($bin, $target)) {
            throw new \RuntimeException('Restore failed.');
        }

        @unlink($dir . '/' . $id . '.json');
    }

    public static function deleteQuarantine(string $id): void
    {
        if (preg_match('/^[a-zA-Z0-9-]+$/', $id) !== 1) {
            return;
        }
        $dir = StorageGuard::dir() . '/quarantine';
        @unlink($dir . '/' . $id . '.bin');
        @unlink($dir . '/' . $id . '.json');
    }

    public static function clearLog(): void
    {
        StorageGuard::write('log', []);
    }

    /** @return array<string, mixed> */
    public static function status(): array
    {
        return [
            'php' => PHP_VERSION,
            'joomla' => JVERSION,
            'version' => '2.1.0',
            'writable' => is_writable(JPATH_ADMINISTRATOR . '/cache'),
            'recipients' => AlertMailer::resolveRecipients(self::settings()),
            'language' => I18n::lang(),
            'pro_active' => PayBoxLicense::isPro(),
        ];
    }
}
