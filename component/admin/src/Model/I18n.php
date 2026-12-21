<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;

/**
 * Strict bilingual resolver: Ukrainian for uk*, English for every other site locale.
 */
final class I18n
{
    public static function lang(): string
    {
        try {
            $tag = strtolower((string) Factory::getApplication()->getLanguage()->getTag());
        } catch (\Throwable $e) {
            $tag = 'en-gb';
        }

        return str_starts_with($tag, 'uk') ? 'uk' : 'en';
    }

    public static function isUk(): bool
    {
        return self::lang() === 'uk';
    }

    public static function t(string $key): string
    {
        $strings = [
            'title' => ['uk' => 'UA Backdoor Guard', 'en' => 'UA Backdoor Guard'],
            'subtitle' => ['uk' => 'Захист файлів, бази даних, файрвол і миттєві сповіщення', 'en' => 'File & database shield, WAF firewall, and instant alerts'],
            'tab_scan' => ['uk' => 'Сканування', 'en' => 'Scan'],
            'tab_selftest' => ['uk' => 'Самотест', 'en' => 'Self-Test'],
            'tab_quarantine' => ['uk' => 'Карантин', 'en' => 'Quarantine'],
            'tab_log' => ['uk' => 'Журнал файрволу', 'en' => 'Firewall Log'],
            'tab_pro' => ['uk' => 'PRO і оновлення', 'en' => 'PRO & Updates'],
            'tab_settings' => ['uk' => 'Налаштування', 'en' => 'Settings'],
            'tab_status' => ['uk' => 'Стан', 'en' => 'Status'],
            'btn_start_scan' => ['uk' => 'Запустити сканування', 'en' => 'Start Scan'],
            'btn_stop_scan' => ['uk' => 'Зупинити', 'en' => 'Stop'],
            'btn_run_selftest' => ['uk' => 'Запустити самотест', 'en' => 'Run Self-Test'],
            'btn_cleanup_selftest' => ['uk' => 'Прибрати тестові сліди', 'en' => 'Clean Up Test Markers'],
            'btn_save' => ['uk' => 'Зберегти налаштування', 'en' => 'Save Settings'],
            'btn_test_email' => ['uk' => 'Надіслати тестовий лист', 'en' => 'Send Test Email'],
            'btn_check_update' => ['uk' => 'Перевірити оновлення', 'en' => 'Check Updates'],
            'btn_check_payment' => ['uk' => 'Перевірити оплату', 'en' => 'Verify Payment'],
            'btn_buy_freemius' => ['uk' => 'Придбати PRO (Freemius)', 'en' => 'Buy PRO (Freemius)'],
            'btn_buy_privat' => ['uk' => 'Оплатити через Приват Конверт', 'en' => 'Pay via Privat Konvert'],
            'btn_open_release' => ['uk' => 'Завантажити нову версію з GitHub', 'en' => 'Download New Version from GitHub'],
            'selftest_title' => ['uk' => 'Наочна перевірка ефективності захисту', 'en' => 'Visual Protection Effectiveness Self-Test'],
            'selftest_desc' => [
                'uk' => 'Створює повністю безпечні тестові маркери, проганяє реальний сканер, перевіряє файрвол (HTTP 403) і доставку листа Суперадміну, а потім підтверджує чистоту сайту.',
                'en' => 'Creates completely inert test markers, runs the real scanner, verifies the WAF firewall (HTTP 403) and Super Admin alert email, then verifies full cleanup.',
            ],
            'mode_auto' => ['uk' => 'Швидкий режим (автоприбирання)', 'en' => 'Quick mode (auto-cleanup)'],
            'mode_paused' => ['uk' => 'Демо з паузою (залишити на 10 хв для ручного скану)', 'en' => 'Paused demo (keep 10 min for manual scan)'],
            'paused_banner' => [
                'uk' => 'Активні безпечні тестові маркери. Ви можете запустити звичайне сканування на вкладці «Сканування», побачити їх у звіті, а потім натиснути «Прибрати тестові сліди».',
                'en' => 'Inert demo markers are currently active. Run a normal scan on the Scan tab to see them detected, then click Clean Up Test Markers.',
            ],
            'step_create_file' => ['uk' => 'Створення безпечного файлу-маркера', 'en' => 'Create inert test file marker'],
            'step_scan_file' => ['uk' => 'Виявлення файлу реальним сканером', 'en' => 'Detect test file with real scanner'],
            'step_create_db' => ['uk' => 'Створення прихованого запису в БД (#__content, кошик)', 'en' => 'Create hidden DB marker (#__content, trashed)'],
            'step_scan_db' => ['uk' => 'Виявлення загрози сканером БД', 'en' => 'Detect marker with DB scanner'],
            'step_waf_probe' => ['uk' => 'Перевірка блокування файрволом (HTTP 403)', 'en' => 'Verify WAF firewall block (HTTP 403)'],
            'step_send_alert' => ['uk' => 'Надсилання листа Суперадміну', 'en' => 'Send Super Admin alert email'],
            'step_cleanup' => ['uk' => 'Повне прибирання і перевірка залишків', 'en' => 'Full cleanup & zero-leftover check'],
            'update_available' => ['uk' => 'Доступна нова версія на GitHub', 'en' => 'New version available on GitHub'],
            'update_latest' => ['uk' => 'У вас встановлена актуальна версія', 'en' => 'You are running the latest version'],
            'pro_active' => ['uk' => 'PRO ліцензія активна (довічний доступ для цього домену)', 'en' => 'PRO license is active (lifetime access for this domain)'],
            'pro_free' => ['uk' => 'Активна безкоштовна редакція Free', 'en' => 'Running Free edition'],
            'pro_desc' => [
                'uk' => 'Ліцензія визначається автоматично за email адміністратора через UA Project Manager / Pay Box без введення ключів вручну.',
                'en' => 'License is verified automatically by site administrator email via UA Project Manager / Pay Box — no manual license keys.',
            ],
            'privat_title' => ['uk' => 'Заявка на оплату через Приват Конверт', 'en' => 'Privat Konvert Payment Request'],
            'privat_crimea_label' => ['uk' => 'Контрольне питання: чий Крим?', 'en' => 'Verification question: Whose is Crimea?'],
            'privat_send' => ['uk' => 'Створити заявку та відкрити Конверт', 'en' => 'Submit Request & Open Konvert'],
            'lang_badge' => ['uk' => 'Мова: Українська (авто за мовою сайту)', 'en' => 'Language: English (auto for non-Ukrainian site locales)'],
        ];

        $lang = self::lang();
        return $strings[$key][$lang] ?? $strings[$key]['en'] ?? $key;
    }
}
