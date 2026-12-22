<?php
declare(strict_types=1);

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\Database\DatabaseInterface;

class com_uabackdoorInstallerScript
{
    public function postflight(string $type, $parent): void
    {
        if ($type === 'uninstall') {
            return;
        }

        try {
            $container = Factory::getContainer();
            $db = $container->has(DatabaseInterface::class)
                ? $container->get(DatabaseInterface::class)
                : Factory::getDbo();

            $location = 'https://raw.githubusercontent.com/portallcomua/UA-Backdoor-Joomla/main/updates.xml';
            $query = $db->getQuery(true)
                ->select($db->quoteName('update_site_id'))
                ->from($db->quoteName('#__update_sites'))
                ->where($db->quoteName('location') . ' = ' . $db->quote($location));
            $db->setQuery($query);
            $siteId = (int) $db->loadResult();

            if ($siteId < 1) {
                $db->insertObject('#__update_sites', (object) [
                    'name' => 'UA Backdoor Guard Joomla',
                    'type' => 'collection',
                    'location' => $location,
                    'enabled' => 1,
                    'last_check_timestamp' => 0,
                    'extra_query' => ''
                ]);
                $siteId = (int) $db->insertid();
            }

            $query = $db->getQuery(true)
                ->select($db->quoteName('extension_id'))
                ->from($db->quoteName('#__extensions'))
                ->where($db->quoteName('type') . ' = ' . $db->quote('component'))
                ->where($db->quoteName('element') . ' = ' . $db->quote('com_uabackdoor'));
            $db->setQuery($query);
            $extensionId = (int) $db->loadResult();

            if ($siteId > 0 && $extensionId > 0) {
                $query = $db->getQuery(true)
                    ->select('1')
                    ->from($db->quoteName('#__update_sites_extensions'))
                    ->where($db->quoteName('update_site_id') . ' = ' . $siteId)
                    ->where($db->quoteName('extension_id') . ' = ' . $extensionId);
                $db->setQuery($query);
                if (!$db->loadResult()) {
                    $db->insertObject('#__update_sites_extensions', (object) [
                        'update_site_id' => $siteId,
                        'extension_id' => $extensionId
                    ]);
                }
            }

            $cache = JPATH_ADMINISTRATOR . '/cache/autoload_psr4.php';
            if (is_file($cache)) {
                @unlink($cache);
            }
        } catch (\Throwable $e) {
            // Do not interrupt component installation/update.
        }
    }
}
