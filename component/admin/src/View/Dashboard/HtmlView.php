<?php
namespace UAServer\Component\UABackdoor\Administrator\View\Dashboard;
defined('_JEXEC') or die;
use Joomla\CMS\MVC\View\HtmlView as BaseView;
use UAServer\Component\UABackdoor\Administrator\Model\ScannerModel;
class HtmlView extends BaseView {
 public array $report=array();public array $state=array();public array $settings=array();public array $quarantine=array();public array $log=array();public array $status=array();
 public function display($tpl=null): void{$this->report=ScannerModel::report();$this->state=ScannerModel::state();$this->settings=ScannerModel::settings();$this->quarantine=ScannerModel::quarantineList();$this->log=ScannerModel::log();$this->status=ScannerModel::status();parent::display($tpl);}
}
