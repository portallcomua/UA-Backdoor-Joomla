<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\CMS\Http\HttpFactory;
use Joomla\CMS\Uri\Uri;

/**
 * Visual self-test simulator verifying file scan, DB scan, HTTP 403 WAF block,
 * Super Admin email delivery, and guaranteed zero-leftover cleanup.
 * Supports quick auto mode and 10-minute paused demo mode.
 */
final class SelfTestModel
{
    public const FILE_SIGNATURE = 'UA-BACKDOOR-GUARD-SAFE-SELFTEST-TOKEN';
    public const DB_SIGNATURE = 'UA-BACKDOOR-GUARD-DB-SELFTEST-TOKEN';
    private const DEMO_TTL_SECONDS = 600;

    /**
     * Returns currently active paused demo markers (auto-purging expired ones).
     *
     * @return array<string, mixed>|null
     */
    public static function activeDemo(): ?array
    {
        $demo = StorageGuard::read('selftest_active_demo', []);
        if (empty($demo['token']) || empty($demo['expires_at'])) {
            return null;
        }
        if (time() >= (int) $demo['expires_at']) {
            self::purgeStaleMarkers();
            return null;
        }
        return [
            'token' => (string) $demo['token'],
            'file' => (string) ($demo['file'] ?? ''),
            'article_id' => (int) ($demo['article_id'] ?? 0),
            'expires_at' => (int) $demo['expires_at'],
            'remaining_sec' => max(0, (int) $demo['expires_at'] - time()),
        ];
    }

    /**
     * Runs the visual self-test pipeline.
     *
     * @param string $scope 'file' | 'database' | 'both'
     * @param bool   $sendEmail Whether to test Super Admin email delivery
     * @param string $runMode 'auto' | 'paused'
     * @param bool   $testWaf Whether to run safe HTTP 403 loopback WAF probe
     * @return array<string, mixed>
     */
    public static function run(
        string $scope = 'both',
        bool $sendEmail = true,
        string $runMode = 'auto',
        bool $testWaf = true
    ): array {
        $started = microtime(true);
        $token = bin2hex(random_bytes(8));
        $paused = ($runMode === 'paused');
        $createdFile = null;
        $createdArticleId = null;

        $report = [
            'token' => $token,
            'scope' => $scope,
            'run_mode' => $paused ? 'paused' : 'auto',
            'paused_active' => $paused,
            'started_at' => gmdate('c'),
            'steps' => [],
            'passed_count' => 0,
            'total_count' => 0,
            'file_detected' => false,
            'database_detected' => false,
            'waf_blocked' => false,
            'alert_result' => null,
            'cleaned_up' => !$paused,
            'leftovers' => ['files' => 0, 'rows' => 0],
            'duration_ms' => 0,
        ];

        // Remove any stale markers from previous runs first
        self::purgeStaleMarkers();

        try {
            if ($scope === 'file' || $scope === 'both') {
                $t0 = microtime(true);
                $createdFile = self::createHarmlessFile($token);
                $relFile = str_replace(JPATH_ROOT . DIRECTORY_SEPARATOR, '', $createdFile);
                $report['steps'][] = [
                    'id' => 'create_file',
                    'label' => I18n::t('step_create_file'),
                    'ok' => true,
                    'detail' => $relFile,
                    'duration_ms' => (int) round((microtime(true) - $t0) * 1000),
                ];

                $t1 = microtime(true);
                $findings = ScannerModel::inspectSingleFile($createdFile);
                $report['file_detected'] = count($findings) > 0;
                $ruleInfo = $report['file_detected'] ? (string) ($findings[0]['message'] ?? 'self-test marker') : '';
                $report['steps'][] = [
                    'id' => 'scan_file',
                    'label' => I18n::t('step_scan_file'),
                    'ok' => $report['file_detected'],
                    'detail' => $report['file_detected']
                        ? (I18n::isUk() ? 'Виявлено правило: ' : 'Matched rule: ') . $ruleInfo
                        : (I18n::isUk() ? 'Сканер не побачив маркер у ' : 'Scanner missed marker in ') . $relFile,
                    'fix_hint' => $report['file_detected']
                        ? ''
                        : (I18n::isUk() ? 'Перевірте права читання файлу та виключення директорій.' : 'Check file read permissions and directory exclusions.'),
                    'duration_ms' => (int) round((microtime(true) - $t1) * 1000),
                ];
            }

            if ($scope === 'database' || $scope === 'both') {
                $t0 = microtime(true);
                $createdArticleId = self::createHarmlessDbRow($token);
                $report['steps'][] = [
                    'id' => 'create_db',
                    'label' => I18n::t('step_create_db'),
                    'ok' => $createdArticleId > 0,
                    'detail' => '#__content #' . $createdArticleId . ' (state=-2)',
                    'duration_ms' => (int) round((microtime(true) - $t0) * 1000),
                ];

                $t1 = microtime(true);
                $dbHits = ScannerModel::scanDatabase(true);
                foreach ($dbHits as $hit) {
                    if (str_contains($hit, '#' . $createdArticleId . ' ')) {
                        $report['database_detected'] = true;
                        break;
                    }
                }
                $report['steps'][] = [
                    'id' => 'scan_db',
                    'label' => I18n::t('step_scan_db'),
                    'ok' => $report['database_detected'],
                    'detail' => $report['database_detected']
                        ? (I18n::isUk() ? 'Загрозу знайдено у #__content #' : 'Detected in #__content #') . $createdArticleId
                        : (I18n::isUk() ? 'Запис не потрапив у вибірку сканування БД.' : 'Row was not detected by DB scanner.'),
                    'fix_hint' => $report['database_detected']
                        ? ''
                        : (I18n::isUk() ? 'Перевірте доступ до таблиці #__content та префікс БД.' : 'Check #__content permissions and DB prefix.'),
                    'duration_ms' => (int) round((microtime(true) - $t1) * 1000),
                ];
            }

            if ($testWaf) {
                $t0 = microtime(true);
                $waf = self::probeFirewall();
                $report['waf_blocked'] = !empty($waf['blocked']);
                $report['steps'][] = [
                    'id' => 'waf_probe',
                    'label' => I18n::t('step_waf_probe'),
                    'ok' => $report['waf_blocked'],
                    'detail' => (string) $waf['detail'],
                    'fix_hint' => $report['waf_blocked']
                        ? ''
                        : (I18n::isUk() ? 'Переконайтесь, що плагін System - UA Backdoor Guard увімкнений і WAF активний.' : 'Verify System - UA Backdoor Guard plugin is enabled and WAF is on.'),
                    'duration_ms' => (int) round((microtime(true) - $t0) * 1000),
                ];
            }

            if ($sendEmail) {
                $t0 = microtime(true);
                $alert = AlertMailer::sendThreatAlert([
                    'severity' => 'medium',
                    'category' => 'self_test',
                    'title' => I18n::isUk()
                        ? 'Самотест: захист успішно виявив тестові маркери'
                        : 'Self-Test: protection detected inert test markers',
                    'location' => trim(
                        ($createdFile ? basename($createdFile) : '') . ' ' .
                        ($createdArticleId ? '#__content #' . $createdArticleId : '')
                    ),
                    'ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'),
                    'agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Admin Self-Test'),
                    'rule' => self::FILE_SIGNATURE,
                    'snippet' => 'Safe marker #' . $token . ($paused ? ' (paused demo mode)' : ' (auto-removed after test)'),
                    'action' => I18n::isUk()
                        ? 'Жодних дій не потрібно. Це підтверджує, що сканер і сповіщення працюють.'
                        : 'No action needed. This confirms scanner and email alerts work properly.',
                    'is_test' => true,
                ]);
                $report['alert_result'] = $alert;
                $sentOk = !empty($alert['sent']);
                $recips = !empty($alert['recipients']) ? implode(', ', $alert['recipients']) : '-';
                $report['steps'][] = [
                    'id' => 'send_alert',
                    'label' => I18n::t('step_send_alert'),
                    'ok' => $sentOk,
                    'detail' => $sentOk
                        ? ((I18n::isUk() ? 'Надіслано на: ' : 'Delivered to: ') . $recips)
                        : (string) ($alert['error'] ?? (I18n::isUk() ? 'Лист не надіслано' : 'Email delivery failed')),
                    'fix_hint' => $sentOk
                        ? ''
                        : (I18n::isUk() ? 'Перевірте налаштування SMTP у Joomla → Глобальні налаштування → Сервер.' : 'Check SMTP settings in Joomla → Global Configuration → Server.'),
                    'duration_ms' => (int) round((microtime(true) - $t0) * 1000),
                ];
            }

            if ($paused) {
                $relPath = $createdFile ? str_replace(JPATH_ROOT . DIRECTORY_SEPARATOR, '', $createdFile) : '';
                StorageGuard::write('selftest_active_demo', [
                    'token' => $token,
                    'file' => $relPath,
                    'article_id' => (int) ($createdArticleId ?? 0),
                    'created_at' => time(),
                    'expires_at' => time() + self::DEMO_TTL_SECONDS,
                ]);
                $report['steps'][] = [
                    'id' => 'cleanup',
                    'label' => I18n::t('step_cleanup'),
                    'ok' => true,
                    'detail' => I18n::isUk()
                        ? 'Пауза 10 хв: маркери залишено для ручної перевірки у сканері.'
                        : 'Paused for 10 min: markers kept for manual scan inspection.',
                    'duration_ms' => 0,
                ];
            }
        } finally {
            if (!$paused) {
                $t0 = microtime(true);
                self::removeFile($createdFile);
                self::removeDbRow($createdArticleId);
                $leftovers = self::countLeftovers();
                $report['leftovers'] = $leftovers;
                $report['cleaned_up'] = ($leftovers['files'] === 0 && $leftovers['rows'] === 0);
                StorageGuard::write('selftest_active_demo', []);
                $report['steps'][] = [
                    'id' => 'cleanup',
                    'label' => I18n::t('step_cleanup'),
                    'ok' => $report['cleaned_up'],
                    'detail' => sprintf(
                        I18n::isUk() ? 'Залишків файлів: %d · записів БД: %d' : 'Leftover files: %d · DB rows: %d',
                        $leftovers['files'],
                        $leftovers['rows']
                    ),
                    'duration_ms' => (int) round((microtime(true) - $t0) * 1000),
                ];
            }
        }

        $total = count($report['steps']);
        $passed = 0;
        foreach ($report['steps'] as $s) {
            if (!empty($s['ok'])) {
                $passed++;
            }
        }
        $report['passed_count'] = $passed;
        $report['total_count'] = $total;
        $report['duration_ms'] = (int) round((microtime(true) - $started) * 1000);

        StorageGuard::write('last_selftest', $report);
        return $report;
    }

    /**
     * Executes a single-use harmless HTTP loopback request verified by the WAF plugin.
     *
     * @return array{blocked: bool, detail: string}
     */
    private static function probeFirewall(): array
    {
        $nonce = bin2hex(random_bytes(16));
        StorageGuard::write('waf_probe', [
            'nonce_hash' => hash('sha256', $nonce),
            'expires_at' => time() + 30,
        ]);

        try {
            $url = rtrim(Uri::root(), '/') . '/index.php?uabg_probe=1&x=' . rawurlencode('eval(base64_decode(uabg))');
            $http = HttpFactory::getHttp();
            $resp = $http->get($url, [
                'X-UABG-SelfTest-Probe' => $nonce,
                'User-Agent' => 'UA-Backdoor-Guard-SelfTest/2.1.0',
            ], 6);

            if ((int) $resp->code === 403) {
                return [
                    'blocked' => true,
                    'detail' => I18n::isUk()
                        ? 'HTTP 403 отримано — файрвол зафіксував і зупинив тестовий запит.'
                        : 'HTTP 403 received — firewall blocked and logged the harmless probe.',
                ];
            }

            return [
                'blocked' => false,
                'detail' => 'HTTP ' . (int) $resp->code . (I18n::isUk() ? ' (очікувався 403)' : ' (expected 403)'),
            ];
        } catch (\Throwable $e) {
            return [
                'blocked' => false,
                'detail' => (I18n::isUk() ? 'Loopback недоступний: ' : 'Loopback unavailable: ') . $e->getMessage(),
            ];
        } finally {
            StorageGuard::write('waf_probe', []);
        }
    }

    /** @return array{files: int, rows: int} */
    public static function countLeftovers(): array
    {
        $files = 0;
        $dirs = array_unique([JPATH_ROOT . '/tmp', StorageGuard::dir()]);
        foreach ($dirs as $dir) {
            foreach (glob($dir . '/uabg_selftest_*.php') ?: [] as $path) {
                if (is_file($path) && !is_link($path)) {
                    $files++;
                }
            }
        }

        $rows = 0;
        try {
            $db = Factory::getDbo();
            $q = $db->getQuery(true)
                ->select('COUNT(*)')
                ->from($db->quoteName('#__content'))
                ->where($db->quoteName('alias') . ' LIKE ' . $db->quote('uabg-selftest-%'));
            $rows = (int) $db->setQuery($q)->loadResult();
        } catch (\Throwable $e) {
            // Ignore when DB unavailable
        }

        return ['files' => $files, 'rows' => $rows];
    }

    /**
     * Purges any leftover self-test markers from previous runs and verifies zero leftovers.
     */
    public static function purgeStaleMarkers(): array
    {
        $removedFiles = 0;
        $dirs = array_unique([JPATH_ROOT . '/tmp', StorageGuard::dir()]);
        foreach ($dirs as $dir) {
            foreach (glob($dir . '/uabg_selftest_*.php') ?: [] as $path) {
                if (is_file($path) && !is_link($path) && @unlink($path)) {
                    $removedFiles++;
                }
            }
        }

        $removedRows = 0;
        try {
            $db = Factory::getDbo();
            $query = $db->getQuery(true)
                ->delete($db->quoteName('#__content'))
                ->where($db->quoteName('alias') . ' LIKE ' . $db->quote('uabg-selftest-%'))
                ->where($db->quoteName('state') . ' = -2');
            $db->setQuery($query)->execute();
            $removedRows = (int) $db->getAffectedRows();
        } catch (\Throwable $e) {
            // Ignore cleanup failure when DB is unavailable
        }

        StorageGuard::write('selftest_active_demo', []);
        StorageGuard::write('waf_probe', []);

        return [
            'files' => $removedFiles,
            'rows' => $removedRows,
            'leftovers' => self::countLeftovers(),
        ];
    }

    private static function createHarmlessFile(string $token): string
    {
        $dir = JPATH_ROOT . '/tmp';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (!is_dir($dir) || !is_writable($dir)) {
            $dir = StorageGuard::dir();
        }

        $path = $dir . '/uabg_selftest_' . $token . '.php';

        // Completely inert: halts immediately and never executes any payload
        $content = "<?php\n"
            . "// " . self::FILE_SIGNATURE . " [{$token}]\n"
            . "// Safe non-executable marker created by UA Backdoor Guard self-test.\n"
            . "defined('_JEXEC') or die;\n"
            . "return;\n"
            . "__halt_compiler();\n";

        if (file_put_contents($path, $content, LOCK_EX) === false) {
            throw new \RuntimeException('Не вдалося створити тестовий файл у ' . $dir);
        }

        @chmod($path, 0600);
        return $path;
    }

    private static function createHarmlessDbRow(string $token): int
    {
        $db = Factory::getDbo();
        $now = gmdate('Y-m-d H:i:s');
        $identity = Factory::getApplication()->getIdentity();
        $userId = (int) ($identity->id ?? 0);

        $catQuery = $db->getQuery(true)
            ->select($db->quoteName('id'))
            ->from($db->quoteName('#__categories'))
            ->where($db->quoteName('extension') . ' = ' . $db->quote('com_content'))
            ->order($db->quoteName('id') . ' ASC');
        $catId = (int) $db->setQuery($catQuery, 0, 1)->loadResult();
        if ($catId <= 0) {
            $catId = 2;
        }

        // Populate all NOT NULL columns so MySQL 8 / MariaDB strict mode accepts the temporary row
        $row = (object) [
            'asset_id' => 0,
            'title' => 'UA Backdoor Guard Self-Test ' . $token,
            'alias' => 'uabg-selftest-' . $token,
            'introtext' => '<!-- ' . self::DB_SIGNATURE . ':' . $token . ' -->',
            'fulltext' => '',
            'state' => -2, // Trashed / never published on frontend
            'catid' => $catId,
            'created' => $now,
            'created_by' => $userId,
            'created_by_alias' => '',
            'modified' => $now,
            'modified_by' => $userId,
            'images' => '{}',
            'urls' => '{}',
            'attribs' => '{}',
            'version' => 1,
            'ordering' => 0,
            'metakey' => '',
            'metadesc' => '',
            'access' => 1,
            'hits' => 0,
            'metadata' => '{}',
            'featured' => 0,
            'language' => '*',
            'note' => 'UA Backdoor Guard temporary self-test',
            'publish_up' => $now,
        ];

        $db->insertObject('#__content', $row, 'id');
        return (int) ($row->id ?? 0);
    }

    private static function removeFile(?string $path): bool
    {
        if ($path === null || $path === '') {
            return true;
        }

        if (!file_exists($path)) {
            return true;
        }

        return @unlink($path);
    }

    private static function removeDbRow(?int $articleId): bool
    {
        if ($articleId === null || $articleId <= 0) {
            return true;
        }

        try {
            $db = Factory::getDbo();
            $query = $db->getQuery(true)
                ->delete($db->quoteName('#__content'))
                ->where($db->quoteName('id') . ' = ' . (int) $articleId)
                ->where($db->quoteName('alias') . ' LIKE ' . $db->quote('uabg-selftest-%'));
            $db->setQuery($query)->execute();
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }
}
