<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\CMS\Http\HttpFactory;
use Joomla\CMS\Uri\Uri;

/**
 * Central UA Project Manager / Pay Box PRO bridge for Joomla.
 * No prices, Freemius IDs, or secret keys are hardcoded here.
 */
final class PayBoxLicense
{
    public const API_BASE = 'https://uaserver.pp.ua/wp-json/upb/v1';
    public const SERVICE = 'ua-backdoor-joomla';
    private const SERVICE_TTL = 43200; // 12 hours
    private const STATUS_TTL = 21600;  // 6 hours
    private const GRACE_TTL = 604800;  // 7 days offline grace

    public static function buyerEmail(): string
    {
        $app = Factory::getApplication();
        $identity = $app->getIdentity();
        $userEmail = trim((string) ($identity->email ?? ''));
        if (filter_var($userEmail, FILTER_VALIDATE_EMAIL)) {
            return strtolower($userEmail);
        }

        $config = $app->getConfig();
        $email = trim((string) $config->get('mailfrom', ''));
        return filter_var($email, FILTER_VALIDATE_EMAIL) ? strtolower($email) : '';
    }

    public static function siteDomain(): string
    {
        $host = (string) (parse_url(Uri::root(), PHP_URL_HOST) ?: ($_SERVER['HTTP_HOST'] ?? ''));
        return strtolower(preg_replace('/^www\./i', '', $host));
    }

    /** @return array<string, mixed> */
    public static function serviceData(bool $force = false): array
    {
        $locale = I18n::isUk() ? 'uk_UA' : 'en_US';
        $cacheKey = 'paybox_service_' . $locale;
        $cached = StorageGuard::read($cacheKey, []);
        $checked = (int) ($cached['_checked'] ?? 0);

        $hasOffer = !empty($cached['checkout_url']) || !empty($cached['url']) || !empty($cached['privat_url']);
        $ttl = $hasOffer ? self::SERVICE_TTL : 300;
        if (!$force && $checked > 0 && (time() - $checked) < $ttl) {
            return $cached;
        }

        $url = self::API_BASE . '/service?' . http_build_query([
            'service' => self::SERVICE,
            'locale' => $locale,
        ]);

        try {
            $http = HttpFactory::getHttp();
            $resp = $http->get($url, ['Accept' => 'application/json', 'User-Agent' => 'UA-Backdoor-Guard-Joomla/2.1.5'], 10);
            if ($resp->code >= 200 && $resp->code < 300) {
                $data = json_decode((string) $resp->body, true);
                if (is_array($data)) {
                    $data['_checked'] = time();
                    StorageGuard::write($cacheKey, $data);
                    return $data;
                }
            }
        } catch (\Throwable $e) {
            // Keep cached snapshot on network errors
        }

        return is_array($cached) ? $cached : [];
    }

    public static function checkoutUrl(): string
    {
        $svc = self::serviceData(false);
        $base = (string) ($svc['checkout_url'] ?? $svc['url'] ?? '');
        if ($base === '' || !str_starts_with(strtolower($base), 'https://')) {
            return '';
        }

        $email = self::buyerEmail();
        $cancel = rtrim(Uri::root(), '/') . '/administrator/index.php?option=com_uabackdoor';
        $sep = str_contains($base, '?') ? '&' : '?';

        return $base . $sep . http_build_query(array_filter([
            'user_email' => $email,
            'readonly_user' => $email !== '' ? 'true' : null,
            'cancel_url' => $cancel,
        ]));
    }

    public static function privatUrl(): string
    {
        $svc = self::serviceData(false);
        if (empty($svc['privat_enabled'])) {
            return '';
        }
        $url = (string) ($svc['privat_url'] ?? '');
        return str_starts_with(strtolower($url), 'https://') ? $url : '';
    }

    public static function proPrice(): string
    {
        $svc = self::serviceData(false);
        return trim((string) ($svc['price'] ?? ''));
    }

    /** @return array<string, mixed> */
    public static function status(bool $force = false): array
    {
        $email = self::buyerEmail();
        $domain = self::siteDomain();
        $cached = StorageGuard::read('paybox_status', []);
        $checked = (int) ($cached['checked'] ?? 0);
        $valid = !empty($cached['valid']);
        $cacheMatches = hash_equals((string) ($cached['domain'] ?? ''), $domain)
            && strtolower((string) ($cached['email'] ?? '')) === $email;

        if (!$force && $cacheMatches && $checked > 0 && (time() - $checked) < self::STATUS_TTL) {
            return $cached;
        }

        if (!$force && $cacheMatches && $checked > 0 && (time() - $checked) <= self::GRACE_TTL && $valid) {
            return $cached;
        }

        if ($email === '' && $domain === '') {
            return ['valid' => false, 'status' => 'missing_identity', 'checked' => time(), 'email' => '', 'domain' => ''];
        }

        try {
            $http = HttpFactory::getHttp();
            $resp = $http->post(
                self::API_BASE . '/license/status',
                [
                    'service' => self::SERVICE,
                    'email' => $email,
                    'domain' => $domain,
                ],
                ['Accept' => 'application/json', 'User-Agent' => 'UA-Backdoor-Guard-Joomla/2.1.5'],
                10
            );

            $data = json_decode((string) $resp->body, true);
            if ($resp->code !== 200 || !is_array($data)) {
                return $cacheMatches && $valid && (time() - $checked) <= self::GRACE_TTL
                    ? $cached
                    : ['valid' => false, 'status' => 'unreachable', 'checked' => time(), 'email' => $email, 'domain' => $domain];
            }

            $env = strtolower(trim((string) ($data['environment'] ?? 'production')));
            $isWhitelist = in_array($env, ['whitelist', 'allowlist'], true);
            $liveEnv = $isWhitelist || $env === '' || $env === '0' || in_array($env, ['production', 'live'], true);
            $isValid = (!empty($data['valid']) || !empty($data['premium'])) && $liveEnv;

            $lockFile = StorageGuard::read('paybox_domain_lock', []);
            $domainHash = hash('sha256', $domain);
            $bound = (string) ($lockFile['hash'] ?? '');
            $status = (string) ($data['status'] ?? $data['state'] ?? ($isValid ? 'active' : 'free'));

            if ($isValid) {
                if ($isWhitelist) {
                    StorageGuard::write('paybox_domain_lock', [
                        'hash' => $domainHash,
                        'bound_at' => gmdate('c'),
                        'environment' => 'whitelist',
                    ]);
                } elseif ($bound === '') {
                    StorageGuard::write('paybox_domain_lock', ['hash' => $domainHash, 'bound_at' => gmdate('c')]);
                } elseif (!hash_equals($bound, $domainHash)) {
                    $isValid = false;
                    $status = 'domain_mismatch';
                }
            }

            $result = [
                'valid' => $isValid,
                'status' => $status,
                'environment' => $env,
                'expires' => (int) ($data['expires'] ?? 0),
                'lifetime' => !empty($data['lifetime']),
                'email' => $email,
                'domain' => $domain,
                'checked' => time(),
            ];
            StorageGuard::write('paybox_status', $result);
            return $result;
        } catch (\Throwable $e) {
            if ($cacheMatches && $valid && (time() - $checked) <= self::GRACE_TTL) {
                return $cached;
            }
            return [
                'valid' => false,
                'status' => 'network_error',
                'error' => $e->getMessage(),
                'email' => $email,
                'domain' => $domain,
                'checked' => time(),
            ];
        }
    }

    public static function isPro(): bool
    {
        $cached = StorageGuard::read('paybox_status', []);
        $checked = (int) ($cached['checked'] ?? 0);
        return !empty($cached['valid'])
            && hash_equals((string) ($cached['domain'] ?? ''), self::siteDomain())
            && strtolower((string) ($cached['email'] ?? '')) === self::buyerEmail()
            && $checked > 0
            && (time() - $checked) <= self::GRACE_TTL;
    }

    /** @return array<string, mixed> */
    public static function requestPrivatKonvert(string $identity, string $email, string $crimea): array
    {
        $cleanEmail = trim($email);
        if ($cleanEmail !== '' && !filter_var($cleanEmail, FILTER_VALIDATE_EMAIL)) {
            return ['ok' => false, 'message' => I18n::isUk() ? 'Вкажіть коректний email.' : 'Please enter a valid email address.'];
        }

        try {
            $http = HttpFactory::getHttp();
            $resp = $http->post(
                self::API_BASE . '/privat/request',
                json_encode([
                    'service' => self::SERVICE,
                    'identity' => trim($identity),
                    'email' => $cleanEmail,
                    'crimea' => trim($crimea),
                ]),
                [
                    'Accept' => 'application/json',
                    'Content-Type' => 'application/json',
                    'User-Agent' => 'UA-Backdoor-Guard-Joomla/2.1.5',
                ],
                15
            );

            $data = json_decode((string) $resp->body, true);
            if ($resp->code >= 200 && $resp->code < 300 && is_array($data)) {
                return $data;
            }

            $msg = is_array($data) && !empty($data['message'])
                ? (string) $data['message']
                : (I18n::isUk() ? 'Pay Box не зміг створити заявку.' : 'Pay Box could not create the request.');
            return ['ok' => false, 'message' => $msg];
        } catch (\Throwable $e) {
            return ['ok' => false, 'message' => $e->getMessage()];
        }
    }
}
