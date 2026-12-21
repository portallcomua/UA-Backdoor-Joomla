<?php
declare(strict_types=1);

namespace UAServer\Component\UABackdoor\Administrator\Model;

defined('_JEXEC') or die;

/**
 * Nginx-safe file storage wrapper for component state, settings, and reports.
 */
final class StorageGuard
{
    private const GUARD_HEADER = "<?php defined('_JEXEC') or die; __halt_compiler(); ?>\n";

    public static function dir(): string
    {
        $dir = JPATH_ADMINISTRATOR . '/cache/com_uabackdoor';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }

        $htaccess = $dir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents(
                $htaccess,
                "Options -Indexes\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n",
                LOCK_EX
            );
        }

        $index = $dir . '/index.html';
        if (!is_file($index)) {
            @file_put_contents($index, '', LOCK_EX);
        }

        return $dir;
    }

    /**
     * @return array<string, mixed>
     */
    public static function read(string $name): array
    {
        $safeName = self::sanitizeKey($name);
        $path = self::dir() . '/' . $safeName . '.php';

        if (!is_file($path)) {
            return [];
        }

        $raw = (string) @file_get_contents($path);
        $pos = strpos($raw, "__halt_compiler(); ?>\n");
        $json = $pos !== false
            ? substr($raw, $pos + strlen("__halt_compiler(); ?>\n"))
            : $raw;

        $decoded = json_decode($json, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function write(string $name, array $data): void
    {
        $safeName = self::sanitizeKey($name);
        $path = self::dir() . '/' . $safeName . '.php';
        $tmp = $path . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $payload = self::GUARD_HEADER . json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );

        if (file_put_contents($tmp, $payload, LOCK_EX) === false) {
            throw new \RuntimeException('Failed to write protected state file: ' . $safeName);
        }

        @chmod($tmp, 0600);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException('Failed to atomically save state file: ' . $safeName);
        }
    }

    private static function sanitizeKey(string $name): string
    {
        $clean = preg_replace('/[^a-zA-Z0-9_-]/', '', $name) ?? 'state';
        return $clean !== '' ? $clean : 'state';
    }
}
