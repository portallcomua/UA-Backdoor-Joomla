<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Controller;

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\CMS\MVC\Controller\BaseController;
use Joomla\CMS\Response\JsonResponse;
use Joomla\CMS\Session\Session;
use UAServer\Component\UABackdoor\Administrator\Model\AlertMailer;
use UAServer\Component\UABackdoor\Administrator\Model\I18n;
use UAServer\Component\UABackdoor\Administrator\Model\PayBoxLicense;
use UAServer\Component\UABackdoor\Administrator\Model\ScannerModel;
use UAServer\Component\UABackdoor\Administrator\Model\SelfTestModel;
use UAServer\Component\UABackdoor\Administrator\Model\Updater;

class DisplayController extends BaseController
{
    protected $default_view = 'dashboard';

    private function auth(): void
    {
        $user = Factory::getApplication()->getIdentity();
        if ($user === null || !$user->authorise('core.admin', 'com_uabackdoor')) {
            throw new \RuntimeException('Forbidden', 403);
        }
    }

    private function out($data, bool $error = false, ?string $message = null): void
    {
        $app = Factory::getApplication();
        $app->setHeader('Content-Type', 'application/json; charset=utf-8', true);
        if ($message === null && $error && is_string($data)) {
            $message = $data;
        }
        echo new JsonResponse($data, $message, $error);
        $app->close();
    }

    private function token(): void
    {
        if (!Session::checkToken('post')) {
            $this->out('Invalid CSRF token', true);
        }
    }

    public function display($cachable = false, $urlparams = [])
    {
        $this->auth();
        parent::display($cachable, $urlparams);
        return $this;
    }

    public function scanStart(): void
    {
        $this->auth();
        $this->token();
        try {
            $this->out(ScannerModel::start());
        } catch (\Throwable $e) {
            $this->out($e->getMessage(), true);
        }
    }

    public function scanBatch(): void
    {
        $this->auth();
        $this->token();
        try {
            $settings = ScannerModel::settings();
            $this->out(ScannerModel::batch((int) $settings['batch_size']));
        } catch (\Throwable $e) {
            $this->out($e->getMessage(), true);
        }
    }

    public function scanStop(): void
    {
        $this->auth();
        $this->token();
        ScannerModel::stop();
        $this->out(['stopped' => true]);
    }

    public function runSelfTest(): void
    {
        $this->auth();
        $this->token();
        try {
            $input = Factory::getApplication()->input;
            $scope = $input->post->getCmd('mode', 'both');
            if (!in_array($scope, ['file', 'database', 'both'], true)) {
                $scope = 'both';
            }
            $runMode = $input->post->getCmd('run_mode', 'auto');
            if (!in_array($runMode, ['auto', 'paused'], true)) {
                $runMode = 'auto';
            }
            $sendEmail = (bool) $input->post->getInt('send_email', 1);
            $testWaf = (bool) $input->post->getInt('test_waf', 1);
            $this->out(SelfTestModel::run($scope, $sendEmail, $runMode, $testWaf));
        } catch (\Throwable $e) {
            SelfTestModel::purgeStaleMarkers();
            $this->out($e->getMessage(), true);
        }
    }

    public function selftestStatus(): void
    {
        $this->auth();
        $this->token();
        $this->out([
            'active_demo' => SelfTestModel::activeDemo(),
            'leftovers' => SelfTestModel::countLeftovers(),
        ]);
    }

    public function cleanupSelfTest(): void
    {
        $this->auth();
        $this->token();
        $this->out(SelfTestModel::purgeStaleMarkers());
    }

    public function checkUpdate(): void
    {
        $this->auth();
        $this->token();
        $force = (bool) Factory::getApplication()->input->post->getInt('force', 1);
        $this->out(Updater::check($force));
    }

    public function checkLicense(): void
    {
        $this->auth();
        $this->token();
        $status = PayBoxLicense::status(true);
        $service = PayBoxLicense::serviceData(true);
        $this->out([
            'license' => $status,
            'price' => (string) ($service['price'] ?? ''),
            'checkout_url' => PayBoxLicense::checkoutUrl(),
            'privat_url' => PayBoxLicense::privatUrl(),
            'privat_enabled' => !empty($service['privat_enabled']),
        ]);
    }

    public function privatRequest(): void
    {
        $this->auth();
        $this->token();
        $i = Factory::getApplication()->input;
        $res = PayBoxLicense::requestPrivatKonvert(
            $i->post->getString('identity', ''),
            $i->post->getString('email', ''),
            $i->post->getString('crimea', '')
        );
        $failed = empty($res['ok']);
        $this->out($res, $failed, $failed ? (string) ($res['message'] ?? 'Request failed') : null);
    }

    public function testAlertEmail(): void
    {
        $this->auth();
        $this->token();
        $res = AlertMailer::sendThreatAlert([
            'severity' => 'low',
            'category' => 'email_check',
            'title' => I18n::isUk() ? 'Перевірка доставки листів Суперадміну' : 'Super Admin alert email delivery test',
            'location' => 'com_uabackdoor / ' . I18n::t('tab_settings'),
            'ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'),
            'agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Admin UI'),
            'rule' => 'manual_email_test',
            'action' => I18n::isUk()
                ? 'Якщо ви отримали цей лист, сповіщення працюють справно.'
                : 'If you received this email, threat alerts are working properly.',
            'is_test' => true,
        ]);
        $failed = empty($res['sent']);
        $errorMsg = $failed ? (string) ($res['error'] ?? (I18n::isUk() ? 'Не вдалося надіслати тестовий лист' : 'Could not send test email')) : null;
        $this->out($res, $failed, $errorMsg);
    }

    public function quarantine(): void
    {
        $this->auth();
        $this->token();
        try {
            ScannerModel::quarantine(Factory::getApplication()->input->post->getString('path'));
            $this->out(['ok' => true]);
        } catch (\Throwable $e) {
            $this->out($e->getMessage(), true);
        }
    }

    public function restore(): void
    {
        $this->auth();
        $this->token();
        try {
            ScannerModel::restore(Factory::getApplication()->input->post->getCmd('id'));
            $this->out(['ok' => true]);
        } catch (\Throwable $e) {
            $this->out($e->getMessage(), true);
        }
    }

    public function deleteQuarantine(): void
    {
        $this->auth();
        $this->token();
        ScannerModel::deleteQuarantine(Factory::getApplication()->input->post->getCmd('id'));
        $this->out(['ok' => true]);
    }

    public function clearLog(): void
    {
        $this->auth();
        $this->token();
        ScannerModel::clearLog();
        $this->out(['ok' => true]);
    }

    public function saveSettings(): void
    {
        $this->auth();
        $this->token();
        $i = Factory::getApplication()->input;
        ScannerModel::saveSettings([
            'batch_size' => $i->post->getInt('batch_size', 150),
            'file_limit' => $i->post->getInt('file_limit', 50000),
            'extensions' => $i->post->getString('extensions'),
            'exclude_dirs' => $i->post->getString('exclude_dirs'),
            'firewall' => $i->post->getInt('firewall', 1),
            'email_alerts' => $i->post->getInt('email_alerts', 1),
            'notify_super_admins' => $i->post->getInt('notify_super_admins', 1),
            'email' => $i->post->getString('email'),
            'schedule' => $i->post->getCmd('schedule', 'off'),
        ]);
        $this->out(['saved' => true]);
    }
}
