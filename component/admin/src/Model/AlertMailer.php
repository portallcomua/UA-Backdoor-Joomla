<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\CMS\Http\HttpFactory;
use Joomla\CMS\Mail\MailerFactoryInterface;
use Joomla\CMS\Uri\Uri;

/**
 * Throttled forensic alert dispatcher for Super Users.
 */
final class AlertMailer
{
    private const THROTTLE_SECONDS = 900; // 15 minutes per rule + IP signature

    /**
     * Sends a forensic threat alert to all configured recipients and active Super Users.
     *
     * @param array{
     *   severity: string,
     *   category: string,
     *   title: string,
     *   location?: string,
     *   ip?: string,
     *   agent?: string,
     *   actor?: string,
     *   rule?: string,
     *   snippet?: string,
     *   action?: string,
     *   is_test?: bool
     * } $event
     * @return array{sent: bool, recipients: array<int, string>, throttled: bool, error?: string}
     */
    public static function sendThreatAlert(array $event): array
    {
        $settings = ScannerModel::settings();
        $isTest = !empty($event['is_test']);

        if (!$isTest && empty($settings['email_alerts'])) {
            return ['sent' => false, 'recipients' => [], 'throttled' => false];
        }

        $fingerprint = hash(
            'sha256',
            ($event['category'] ?? 'threat') . '|' .
            ($event['rule'] ?? '') . '|' .
            ($event['ip'] ?? '') . '|' .
            ($event['location'] ?? '')
        );

        $throttleInfo = self::checkThrottle($fingerprint, $isTest);
        if ($throttleInfo['skip']) {
            return ['sent' => false, 'recipients' => [], 'throttled' => true];
        }

        $recipients = self::resolveRecipients($settings);
        if (!$recipients) {
            return [
                'sent' => false,
                'recipients' => [],
                'throttled' => false,
                'error' => 'No active Super User or custom alert email found.',
            ];
        }

        $host = (string) (parse_url(Uri::root(), PHP_URL_HOST) ?: ($_SERVER['HTTP_HOST'] ?? 'joomla-site'));
        $severity = strtoupper((string) ($event['severity'] ?? 'HIGH'));
        $prefix = $isTest ? '[ТЕСТ] ' : '';
        $subject = sprintf(
            '%s[UA Backdoor Guard · %s] %s — %s',
            $prefix,
            $severity,
            self::sanitizeHeader((string) ($event['title'] ?? 'Зафіксовано загрозу')),
            self::sanitizeHeader($host)
        );

        $timestamp = gmdate('Y-m-d H:i:s') . ' UTC';
        $repeated = (int) $throttleInfo['suppressed'];

        $lines = [
            $isTest
                ? 'ЦЕ БЕЗПЕЧНЕ ТЕСТОВЕ ПОВІДОМЛЕННЯ UA BACKDOOR GUARD.'
                : 'УВАГА! Система захисту зафіксувала потенційну загрозу на сайті.',
            '',
            'Сайт: ' . $host . ' (' . Uri::root() . ')',
            'Час: ' . $timestamp,
            'Рівень ризику: ' . $severity,
            'Подія: ' . (string) ($event['title'] ?? '-'),
            'Категорія: ' . (string) ($event['category'] ?? '-'),
            'Де виявлено: ' . (string) ($event['location'] ?? '-'),
            'Правило / сигнатура: ' . (string) ($event['rule'] ?? '-'),
            'IP-адреса: ' . (string) ($event['ip'] ?? 'Невідомо'),
            'User-Agent: ' . mb_substr((string) ($event['agent'] ?? '-'), 0, 220),
            'Виконавець дії: ' . mb_substr((string) ($event['actor'] ?? 'не визначений'), 0, 180),
        ];

        if ($repeated > 0) {
            $lines[] = 'Повторів згруповано за попередні 15 хв: ' . $repeated;
        }

        if (!empty($event['snippet'])) {
            $lines[] = '';
            $lines[] = 'Безпечний фрагмент (обрізано):';
            $lines[] = '---';
            $lines[] = mb_substr((string) $event['snippet'], 0, 300);
            $lines[] = '---';
        }

        $lines[] = '';
        $lines[] = 'Рекомендована дія: ' . (string) ($event['action'] ?? 'Увійдіть у панель Joomla → UA Backdoor Guard та перевірте журнал безпеки.');
        $lines[] = '';
        $lines[] = 'Панель компонента: ' . rtrim(Uri::root(), '/') . '/administrator/index.php?option=com_uabackdoor';

        $plainBody = implode("\n", $lines);

        $sent = false;
        $error = null;

        try {
            $config = Factory::getApplication()->getConfig();
            $mailer = Factory::getContainer()->has(MailerFactoryInterface::class)
                ? Factory::getContainer()->get(MailerFactoryInterface::class)->createMailer()
                : Factory::getMailer();
            $mailFrom = (string) $config->get('mailfrom');
            $fromName = (string) $config->get('fromname', 'Joomla Security');

            if (filter_var($mailFrom, FILTER_VALIDATE_EMAIL)) {
                $mailer->setSender([$mailFrom, self::sanitizeHeader($fromName)]);
            }

            foreach ($recipients as $email) {
                $mailer->addRecipient($email);
            }

            $mailer->setSubject($subject);
            $mailer->setBody($plainBody);
            $mailer->isHtml(false);
            $sent = (bool) $mailer->Send();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        self::sendTelegram($settings, $subject . "\n\n" . $plainBody);

        $result = [
            'sent' => $sent,
            'recipients' => $recipients,
            'throttled' => false,
        ];

        if ($error !== null) {
            $result['error'] = $error;
        }

        return $result;
    }

    /**
     * Resolves alert email addresses: custom email plus active Super Users.
     *
     * @param array<string, mixed> $settings
     * @return array<int, string>
     */
    public static function resolveRecipients(array $settings): array
    {
        $emails = [];
        $custom = trim((string) ($settings['email'] ?? ''));

        if ($custom !== '' && filter_var($custom, FILTER_VALIDATE_EMAIL)) {
            $emails[strtolower($custom)] = $custom;
        }

        if (!empty($settings['notify_super_admins'])) {
            try {
                $db = Factory::getDbo();
                $query = $db->getQuery(true)
                    ->select('DISTINCT ' . $db->quoteName('u.email'))
                    ->from($db->quoteName('#__users', 'u'))
                    ->join(
                        'INNER',
                        $db->quoteName('#__user_usergroup_map', 'm')
                        . ' ON ' . $db->quoteName('m.user_id') . ' = ' . $db->quoteName('u.id')
                    )
                    ->where($db->quoteName('m.group_id') . ' = 8')
                    ->where($db->quoteName('u.block') . ' = 0')
                    ->where($db->quoteName('u.sendEmail') . ' = 1');

                $db->setQuery($query, 0, 20);
                $rows = $db->loadColumn() ?: [];

                foreach ($rows as $row) {
                    $mail = trim((string) $row);
                    if (filter_var($mail, FILTER_VALIDATE_EMAIL)) {
                        $emails[strtolower($mail)] = $mail;
                    }
                }
            } catch (\Throwable $e) {
                // Keep custom recipient if DB lookup fails during early bootstrap
            }
        }

        return array_values($emails);
    }

    /**
     * @return array{skip: bool, suppressed: int}
     */
    private static function checkThrottle(string $fingerprint, bool $isTest): array
    {
        if ($isTest) {
            return ['skip' => false, 'suppressed' => 0];
        }

        $store = StorageGuard::read('alert_throttle');
        $now = time();

        // Prune expired buckets
        foreach ($store as $key => $entry) {
            if (!is_array($entry) || (int) ($entry['until'] ?? 0) < $now) {
                unset($store[$key]);
            }
        }

        $current = $store[$fingerprint] ?? null;
        if (is_array($current) && (int) ($current['until'] ?? 0) >= $now) {
            $store[$fingerprint]['count'] = (int) ($current['count'] ?? 0) + 1;
            StorageGuard::write('alert_throttle', $store);
            return ['skip' => true, 'suppressed' => (int) $store[$fingerprint]['count']];
        }

        $suppressed = is_array($current) ? (int) ($current['count'] ?? 0) : 0;
        $store[$fingerprint] = ['until' => $now + self::THROTTLE_SECONDS, 'count' => 0];
        StorageGuard::write('alert_throttle', $store);

        return ['skip' => false, 'suppressed' => $suppressed];
    }

    /**
     * @param array<string, mixed> $settings
     */
    private static function sendTelegram(array $settings, string $message): void
    {
        $token = trim((string) ($settings['telegram_token'] ?? ''));
        $chatId = trim((string) ($settings['telegram_chat'] ?? ''));

        if ($token === '' || $chatId === '') {
            return;
        }

        try {
            $http = HttpFactory::getHttp(['timeout' => 5]);
            $http->post(
                'https://api.telegram.org/bot' . rawurlencode($token) . '/sendMessage',
                [
                    'chat_id' => $chatId,
                    'text' => mb_substr($message, 0, 3900),
                ]
            );
        } catch (\Throwable $e) {
            // Never interrupt security response on Telegram outage
        }
    }

    private static function sanitizeHeader(string $value): string
    {
        return trim((string) preg_replace('/[\r\n]+/', ' ', $value));
    }
}
