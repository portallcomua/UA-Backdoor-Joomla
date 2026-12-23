<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Http\HttpFactory;

/**
 * GitHub release update checker for UA Backdoor Guard (Joomla).
 */
final class Updater
{
    public const CURRENT_VERSION = '2.1.5';
    private const RELEASE_API = 'https://api.github.com/repos/portallcomua/UA-Backdoor-Joomla/releases/latest';
    private const CACHE_TTL = 21600; // 6 hours

    /** @return array<string, mixed> */
    public static function check(bool $force = false): array
    {
        $cached = StorageGuard::read('github_update_cache_215', []);
        $checked = (int) ($cached['checked'] ?? 0);

        if (!$force && $checked > 0 && (time() - $checked) < self::CACHE_TTL) {
            return $cached;
        }

        $result = [
            'current' => self::CURRENT_VERSION,
            'latest' => self::CURRENT_VERSION,
            'has_update' => false,
            'download_url' => 'https://github.com/portallcomua/UA-Backdoor-Joomla/releases/latest',
            'release_url' => 'https://github.com/portallcomua/UA-Backdoor-Joomla/releases',
            'notes' => '',
            'checked' => time(),
            'error' => null,
        ];

        try {
            $http = HttpFactory::getHttp();
            $resp = $http->get(
                self::RELEASE_API,
                [
                    'Accept' => 'application/vnd.github+json',
                    'User-Agent' => 'UA-Backdoor-Guard-Joomla/' . self::CURRENT_VERSION,
                ],
                8
            );

            if ($resp->code !== 200) {
                $result['error'] = 'GitHub HTTP ' . $resp->code;
                return $checked > 0 ? $cached : $result;
            }

            $data = json_decode((string) $resp->body, true);
            if (!is_array($data) || empty($data['tag_name'])) {
                return $result;
            }

            $latest = ltrim(trim((string) $data['tag_name']), 'vV');
            if (preg_match('/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/', $latest) !== 1) {
                return $result;
            }

            $result['latest'] = $latest;
            $result['has_update'] = version_compare($latest, self::CURRENT_VERSION, '>');
            $result['notes'] = mb_substr(strip_tags((string) ($data['body'] ?? '')), 0, 800);

            $htmlUrl = (string) ($data['html_url'] ?? '');
            if (str_starts_with(strtolower($htmlUrl), 'https://github.com/')) {
                $result['release_url'] = $htmlUrl;
            }

            $expectedPackage = 'ua-backdoor-guard-joomla-' . $latest . '.zip';
            foreach ((array) ($data['assets'] ?? []) as $asset) {
                $name = strtolower((string) ($asset['name'] ?? ''));
                $dl = (string) ($asset['browser_download_url'] ?? '');
                if (
                    $name === $expectedPackage &&
                    str_starts_with(strtolower($dl), 'https://github.com/portallcomua/')
                ) {
                    $result['download_url'] = $dl;
                    break;
                }
            }

            StorageGuard::write('github_update_cache_215', $result);
            return $result;
        } catch (\Throwable $e) {
            $result['error'] = $e->getMessage();
            return $checked > 0 ? $cached : $result;
        }
    }
}
