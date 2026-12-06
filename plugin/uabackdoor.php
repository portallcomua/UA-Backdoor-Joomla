<?php
defined('_JEXEC') or die;
use Joomla\CMS\Plugin\CMSPlugin;
use Joomla\CMS\Factory;
use UAServer\Component\UABackdoor\Administrator\Model\ScannerModel;
class PlgSystemUabackdoor extends CMSPlugin {
 public function onAfterInitialise(): void {
  if(!$this->params->get('firewall',1))return;
  $app=Factory::getApplication();if(!$app->isClient('site'))return;
  $uri=(string)($_SERVER['REQUEST_URI']??'');$decoded=$uri;for($i=0;$i<2;$i++){$n=rawurldecode($decoded);if($n===$decoded)break;$decoded=$n;}
  $payload='';foreach(array($_GET,$_POST,$_COOKIE) as $v)if($v)$payload.=' '.substr(json_encode($v),0,6000);$payload=rawurldecode($payload);
  $bad=preg_match('/(?:<\?php|\bunion\s+(?:all\s+)?select\b|\bauto_prepend_file\b|(?:\.\.\/){2,})/i',$decoded)||preg_match('/(?:<\?php|\beval\s*\(\s*(?:base64_decode|gzinflate)|\b(?:shell_exec|passthru|system)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE))/i',$payload);
  if($bad){$ip=$this->clientIp();ScannerModel::addAttack('Suspicious request',$decoded,$ip);$app->setHeader('status',403,true);echo 'Forbidden by UA Backdoor Guard';$app->close();}
  $this->protectDirs();
 }
 private function clientIp(): string{$ips=array($_SERVER['HTTP_CF_CONNECTING_IP']??'',$_SERVER['REMOTE_ADDR']??'');foreach($ips as $ip)if(filter_var($ip,FILTER_VALIDATE_IP))return $ip;return '';}
 private function protectDirs(): void{$dirs=array(JPATH_ROOT.'/images',JPATH_ROOT.'/media',JPATH_ROOT.'/tmp',JPATH_ROOT.'/cache');$mark='# UA Backdoor Guard: disable executable uploads';foreach($dirs as $d){if(!is_dir($d)||!is_writable($d))continue;$f=$d.'/.htaccess';$old=is_file($f)?(string)@file_get_contents($f):'';if(strpos($old,$mark)!==false)continue;$rules="\n".$mark."\n<FilesMatch \"\\.(?i:php[0-9]*|phtml|phar|pht|inc)$\">\n<IfModule mod_authz_core.c>Require all denied</IfModule>\n<IfModule !mod_authz_core.c>Deny from all</IfModule>\n</FilesMatch>\n";@file_put_contents($f,$old.$rules,LOCK_EX);}}
}
