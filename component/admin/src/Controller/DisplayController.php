<?php
namespace UAServer\\Component\\UABackdoor\\Administrator\\Controller;
defined('_JEXEC') or die;
use Joomla\\CMS\\Factory;
use Joomla\\CMS\\MVC\\Controller\\BaseController;
use Joomla\\CMS\\Response\\JsonResponse;
use Joomla\\CMS\\Session\\Session;
use UAServer\\Component\\UABackdoor\\Administrator\\Model\\ScannerModel;
use UAServer\\Component\\UABackdoor\\Administrator\\Model\\AdvancedAudit;

class DisplayController extends BaseController {
 private function auth(): void { if(!Factory::getApplication()->getIdentity()->authorise('core.admin','com_uabackdoor')) throw new \\RuntimeException('Forbidden',403); }
 private function out($data,$error=false): void { echo new JsonResponse($data,null,$error); Factory::getApplication()->close(); }
 private function token(): void { if(!Session::checkToken('post')) $this->out('Invalid token',true); }
 public function display($cachable=false,$urlparams=array()){ $this->auth(); parent::display($cachable,$urlparams); return $this; }
 public function scanStart(): void { $this->auth();$this->token();try{$this->out(ScannerModel::start());}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function scanBatch(): void { $this->auth();$this->token();try{$this->out(ScannerModel::batch(150));}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function scanStop(): void { $this->auth();$this->token();ScannerModel::stop();$this->out(array('stopped'=>true)); }
 public function quarantine(): void { $this->auth();$this->token();try{ScannerModel::quarantine(Factory::getApplication()->input->post->getString('path'));$this->out(array('ok'=>true));}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function restore(): void { $this->auth();$this->token();try{ScannerModel::restore(Factory::getApplication()->input->post->getCmd('id'));$this->out(array('ok'=>true));}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function deleteQuarantine(): void { $this->auth();$this->token();try{ScannerModel::deleteQuarantine(Factory::getApplication()->input->post->getCmd('id'));$this->out(array('ok'=>true));}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function clearLog(): void { $this->auth();$this->token();ScannerModel::clearLog();$this->out(array('ok'=>true)); }
 public function saveSettings(): void { $this->auth();$this->token();$i=Factory::getApplication()->input;ScannerModel::saveSettings(array('batch_size'=>$i->post->getInt('batch_size',150),'file_limit'=>$i->post->getInt('file_limit',30000),'extensions'=>$i->post->getString('extensions'),'exclude_dirs'=>$i->post->getString('exclude_dirs'),'firewall'=>$i->post->getInt('firewall',1)));$this->out(array('saved'=>true)); }
 public function allowPath(): void { $this->auth();$this->token();try{AdvancedAudit::allowPath(Factory::getApplication()->input->post->getString('path'));$this->out(array('ok'=>true));}catch(\\Throwable $e){$this->out($e->getMessage(),true);} }
 public function saveAdvancedSettings(): void { $this->auth();$this->token();$i=Factory::getApplication()->input;AdvancedAudit::saveSettings(array('schedule'=>$i->post->getCmd('schedule','off'),'email'=>$i->post->getString('email'),'telegram_token'=>$i->post->getString('telegram_token'),'telegram_chat'=>$i->post->getString('telegram_chat'),'paybox_service'=>$i->post->getString('paybox_service','ua-backdoor-guard'),'paybox_email'=>$i->post->getString('paybox_email')));$this->out(array('saved'=>true)); }
 public function checkLicense(): void { $this->auth();$this->token();$this->out(AdvancedAudit::licenseStatus()); }
 public function allowPaths(): void { $this->auth();$this->token();$i=Factory::getApplication()->input;$paths=json_decode($i->post->getString('paths','[]'),true);if(!is_array($paths))$paths=array();$done=0;foreach(array_slice($paths,0,200) as $path){try{AdvancedAudit::allowPath((string)$path);$done++;}catch(\\Throwable $e){}}$this->out(array('saved'=>$done)); }
 public function payboxService(): void { $this->auth();$this->token();$this->out(AdvancedAudit::payboxService()); }
}
