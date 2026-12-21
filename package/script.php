<?php
declare(strict_types=1);

defined('_JEXEC') or die;

use Joomla\CMS\Factory;
use Joomla\Database\DatabaseInterface;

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

            $query = $db->getQuery(true)
                ->update($db->quoteName('#__extensions'))
                ->set($db->quoteName('enabled') . ' = 1')
                ->where($db->quoteName('type') . ' = ' . $db->quote('plugin'))
                ->where($db->quoteName('folder') . ' = ' . $db->quote('system'))
                ->where($db->quoteName('element') . ' = ' . $db->quote('uabackdoor'));

            $db->setQuery($query)->execute();

            // Rebuild Joomla PSR-4 autoloader cache so new namespace mappings apply immediately
            $psr4Cache = JPATH_ADMINISTRATOR . '/cache/autoload_psr4.php';
            if (is_file($psr4Cache)) {
                @unlink($psr4Cache);
            }

            // Clear any stale rate-limit bans left by earlier versions
            $cacheDir = JPATH_ADMINISTRATOR . '/cache/com_uabackdoor';
            if (is_dir($cacheDir)) {
                foreach (glob($cacheDir . '/rate_*.php') ?: [] as $rateFile) {
                    @unlink($rateFile);
                }
            }
        } catch (\Throwable $e) {
            // Do not fail package installation if plugin activation can be toggled manually
        }
    }
}
