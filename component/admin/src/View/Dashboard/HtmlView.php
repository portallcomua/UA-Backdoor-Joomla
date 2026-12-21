<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\View\Dashboard;

defined('_JEXEC') or die;

use Joomla\CMS\MVC\View\HtmlView as BaseView;
use UAServer\Component\UABackdoor\Administrator\Model\PayBoxLicense;
use UAServer\Component\UABackdoor\Administrator\Model\ScannerModel;
use UAServer\Component\UABackdoor\Administrator\Model\SelfTestModel;
use UAServer\Component\UABackdoor\Administrator\Model\StorageGuard;
use UAServer\Component\UABackdoor\Administrator\Model\Updater;

final class HtmlView extends BaseView
{
    public array $report = [];
    public array $state = [];
    public array $settings = [];
    public array $quarantine = [];
    public array $log = [];
    public array $status = [];
    public array $lastSelfTest = [];
    public ?array $activeDemo = null;
    public array $updateInfo = [];
    public array $licenseInfo = [];
    public string $checkoutUrl = '';
    public string $privatUrl = '';
    public string $proPrice = '';

    public function display($tpl = null): void
    {
        $this->report = ScannerModel::report();
        $this->state = ScannerModel::state();
        $this->settings = ScannerModel::settings();
        $this->quarantine = ScannerModel::quarantineList();
        $this->log = ScannerModel::log();
        $this->status = ScannerModel::status();
        $this->lastSelfTest = StorageGuard::read('last_selftest', []);
        $this->activeDemo = SelfTestModel::activeDemo();
        $this->updateInfo = Updater::check(false);
        $this->licenseInfo = PayBoxLicense::status(false);
        $this->checkoutUrl = PayBoxLicense::checkoutUrl();
        $this->privatUrl = PayBoxLicense::privatUrl();
        $this->proPrice = PayBoxLicense::proPrice();
        parent::display($tpl);
    }
}
