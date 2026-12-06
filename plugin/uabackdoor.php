<?php
defined('_JEXEC') or die;
use Joomla\CMS\Plugin\CMSPlugin;
use Joomla\CMS\Factory;
class PlgSystemUabackdoor extends CMSPlugin {
 public function onAfterInitialise(): void {
  $settings=json_decode((string)@file_get_contents(JPATH_ADMINISTRATOR.'/cache/com_uabackdoor/settings.json'),true);
  $app=Factory::getApplication();if(!$app->isClient('site'))return;
  try {
   $advanced=JPATH_ADMINISTRATOR.'/components/com_uabackdoor/src/Model/AdvancedAudit.php';
   if(is_file($advanced)) require_once $advanced;
   \UAServer\Component\UABackdoor\Administrator\Model\AdvancedAudit::scheduled();
  } catch (\Throwable $e) {}
  if(is_array($settings)&&empty($settings['firewall']))return;
  $uri=(string)($_SERVER['REQUEST_URI']??'');$decoded=$uri;for($i=0;$i<2;$i++){$n=rawurldecode($decoded);if($n===$decoded)break;$decoded=$n;}
  $payload='';foreach(array($_GET,$_POST,$_COOKIE) as $v)if($v)$payload.=' '.substr(json_encode($v),0,6000);$payload=rawurldecode($payload);
  $ip=$this->clientIp();if($ip&&$this->isBanned($ip)){$app->setHeader('status',429,true);echo 'Temporarily blocked';$app->close();}
  $bad=preg_match('/(?:<\?php|\bunion\s+(?:all\s+)?select\b|\bauto_prepend_file\b|(?:\.\.\/){2,}|(?:^|\/)configuration\.php(?:$|[?\/]))/i',$decoded)||preg_match('/(?:<\?php|\beval\s*\(\s*(?:base64_decode|gzinflate)|\b(?:shell_exec|passthru|system)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE))/i',$payload);
  if($bad){$this->logAttack('Suspicious request',$decoded,$ip);$app->setHeader('status',403,true);echo 'Forbidden by UA Backdoor Guard';$app->close();}
  $this->protectDirs();
 }
 private function logAttack(string $type,string $uri,string $ip): void {
  $d=JPATH_ADMINISTRATOR.'/cache/com_uabackdoor';if(!is_dir($d))@mkdir($d,0750,true);
  $f=$d.'/log.json';$a=json_decode((string)@file_get_contents($f),true);if(!is_array($a))$a=array();
  array_unshift($a,array('date'=>date('c'),'type'=>$type,'uri'=>substr($uri,0,500),'ip'=>$ip));
  $tmp=$f.'.tmp';file_put_contents($tmp,json_encode(array_slice($a,0,100)),LOCK_EX);@chmod($tmp,0600);@rename($tmp,$f);
  if($ip){$rf=$d.'/rate-'.md5($ip).'.json';$v=json_decode((string)@file_get_contents($rf),true);$now=time();if(!is_array($v)||($v['until']??0)<$now)$v=array('count'=>0,'until'=>$now+900);$v['count']++;if($v['count']>=20)$v['ban']=$now+900;file_put_contents($rf,json_encode($v),LOCK_EX);}
 }
 private function isBanned(string $ip): bool {$d=JPATH_ADMINISTRATOR.'/cache/com_uabackdoor';$f=$d.'/rate-'.md5($ip).'.json';$v=json_decode((string)@file_get_contents($f),true);return is_array($v)&&!empty($v['ban'])&&(int)$v['ban']>time();}
 private function clientIp(): string{$ips=array($_SERVER['HTTP_CF_CONNECTING_IP']??'',$_SERVER['REMOTE_ADDR']??'');foreach($ips as $ip)if(filter_var($ip,FILTER_VALIDATE_IP))return $ip;return '';}
 private function protectDirs(): void{$dirs=array(JPATH_ROOT.'/images',JPATH_ROOT.'/media',JPATH_ROOT.'/tmp',JPATH_ROOT.'/cache');$mark='# UA Backdoor Guard: disable executable uploads';foreach($dirs as $d){if(!is_dir($d)||!is_writable($d))continue;$f=$d.'/.htaccess';$old=is_file($f)?(string)@file_get_contents($f):'';if(strpos($old,$mark)!==false)continue;$rules="\n".$mark."\n<FilesMatch \"\\.(?i:php[0-9]*|phtml|phar|pht|phps|inc)$\">\n<IfModule mod_authz_core.c>Require all denied</IfModule>\n<IfModule !mod_authz_core.c>Deny from all</IfModule>\n</FilesMatch>\n";@file_put_contents($f,$old.$rules,LOCK_EX);}}
}
