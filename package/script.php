<?php
declare(strict_types=1);

defined('_JEXEC') or die;

use Joomla\\CMS\\Factory;
use Joomla\\Database\\DatabaseInterface;

class pkg_uabackdoorInstallerScript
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
            $name = 'UA Backdoor Guard Joomla';

            $query = $db->getQuery(true)
                ->select($db->quoteName('update_site_id'))
                ->from($db->quoteName('#__update_sites'))
                ->where($db->quoteName('location') . ' = ' . $db->quote($location));
            $db->setQuery($query);
            $siteId = (int) $db->loadResult();

            if ($siteId < 1) {
                $row = (object) [
                    'name' => $name,
                    'type' => 'collection',
                    'location' => $location,
                    'enabled' => 1,
                    'last_check_timestamp' => 0,
                    'extra_query' => ''
                ];
                $db->insertObject('#__update_sites', $row);
                $siteId = (int) $db->insertid();
            } else {
                $query = $db->getQuery(true)
                    ->update($db->quoteName('#__update_sites'))
                    ->set($db->quoteName('name') . ' = ' . $db->quote($name))
                    ->set($db->quoteName('enabled') . ' = 1')
                    ->where($db->quoteName('update_site_id') . ' = ' . $siteId);
                $db->setQuery($query)->execute();
            }

            // Associate all installed extension records served by this feed.
            $targets = [
                ['type' => 'component', 'element' => 'com_uabackdoor', 'folder' => ''],
                ['type' => 'plugin', 'element' => 'uabackdoor', 'folder' => 'system'],
                ['type' => 'package', 'element' => 'pkg_uabackdoor', 'folder' => '']
            ];

            foreach ($targets as $target) {
                $query = $db->getQuery(true)
                    ->select($db->quoteName('extension_id'))
                    ->from($db->quoteName('#__extensions'))
                    ->where($db->quoteName('type') . ' = ' . $db->quote($target['type']))
                    ->where($db->quoteName('element') . ' = ' . $db->quote($target['element']));
                if ($target['type'] === 'plugin') {
                    $query->where($db->quoteName('folder') . ' = ' . $db->quote($target['folder']));
                }
                $db->setQuery($query);
                $extensionId = (int) $db->loadResult();

                if ($extensionId < 1) {
                    continue;
                }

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

            // Enable the system firewall plugin after package installation/update.
            $query = $db->getQuery(true)
                ->update($db->quoteName('#__extensions'))
                ->set($db->quoteName('enabled') . ' = 1')
                ->where($db->quoteName('type') . ' = ' . $db->quote('plugin'))
                ->where($db->quoteName('folder') . ' = ' . $db->quote('system'))
                ->where($db->quoteName('element') . ' = ' . $db->quote('uabackdoor'));
            $db->setQuery($query)->execute();

            $psr4Cache = JPATH_ADMINISTRATOR . '/cache/autoload_psr4.php';
            if (is_file($psr4Cache)) {
                @unlink($psr4Cache);
            }

            $cacheDir = JPATH_ADMINISTRATOR . '/cache/com_uabackdoor';
            if (is_dir($cacheDir)) {
                foreach (glob($cacheDir . '/rate_*.php') ?: [] as $rateFile) {
                    @unlink($rateFile);
                }
            }
        } catch (\\Throwable $e) {
            // Never interrupt installation if update-site registration is unavailable.
        }
    }
}
