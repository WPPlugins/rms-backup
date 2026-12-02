<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) { exit; }

/**
 * Maps archive paths to the directories WordPress is actually configured to use.
 *
 * Archives always describe a site in the standard layout (wp-content/plugins/…),
 * whatever the real locations are. The content, plugin, must-use plugin, theme
 * and uploads directories can each be moved, so every one of them is a separate
 * root. This keeps archives of a standard installation unchanged and lets an
 * archive be restored onto a site that uses a different layout.
 */
final class Site_Paths {
    /**
     * Configured roots keyed by archive prefix, most specific first.
     *
     * @return array<string, string> Prefix ('' is the WordPress directory) => directory.
     */
    public static function roots(): array {
        $roots = [];
        if (defined('WPMU_PLUGIN_DIR')) { $roots['wp-content/mu-plugins'] = WPMU_PLUGIN_DIR; }
        if (defined('WP_PLUGIN_DIR')) { $roots['wp-content/plugins'] = WP_PLUGIN_DIR; }
        if (function_exists('get_theme_root')) { $roots['wp-content/themes'] = get_theme_root(); }
        $uploads = self::uploads_directory();
        if ($uploads !== '') { $roots['wp-content/uploads'] = $uploads; }
        if (defined('WP_CONTENT_DIR')) { $roots['wp-content'] = WP_CONTENT_DIR; }
        $roots[''] = ABSPATH;
        return array_map(static function ($directory): string {
            return rtrim(str_replace('\\', '/', (string) $directory), '/');
        }, $roots);
    }

    /** The network-wide uploads directory; a sub-site context must not narrow it. */
    private static function uploads_directory(): string {
        if (!function_exists('wp_upload_dir')) { return ''; }
        $switched = function_exists('is_multisite') && is_multisite() && !is_main_site();
        if ($switched) { switch_to_blog(get_main_site_id()); }
        try { $uploads = wp_upload_dir(null, false); }
        finally { if ($switched) { restore_current_blog(); } }
        return is_array($uploads) ? (string) ($uploads['basedir'] ?? '') : '';
    }

    /** Archive prefix of the root that owns an archive path. */
    public static function owner(string $path, ?array $roots = null): string {
        foreach (array_keys($roots ?? self::roots()) as $prefix) {
            if ($prefix !== '' && ($path === $prefix || strpos($path, $prefix . '/') === 0)) { return $prefix; }
        }
        return '';
    }

    /**
     * Splits an archive path into a real root directory and the path below it.
     * A configured directory that does not exist yet is expressed relative to its
     * closest existing parent, so it can be created by the confined writer.
     *
     * @return array{0: string, 1: string} Root directory and relative path ('' is the root itself).
     */
    public static function locate(string $path): array {
        $roots = self::roots();
        $path = rtrim($path, '/');
        $prefix = self::owner($path, $roots);
        $root = $roots[$prefix];
        $relative = $prefix === '' ? $path : (string) substr($path, strlen($prefix) + 1);
        while (!is_dir($root) && dirname($root) !== $root) {
            $relative = rtrim(basename($root) . '/' . $relative, '/');
            $root = dirname($root);
        }
        return [$root, $relative];
    }

    /** Real location of an archive path, without any filesystem checks on it. */
    public static function path(string $path): string {
        [$root, $relative] = self::locate($path);
        return $relative === '' ? $root : rtrim($root, '/') . '/' . $relative;
    }

    /** Confined location: rejects traversal and symbolic links below the owning root. */
    public static function resolve(string $path): string {
        [$root, $relative] = self::locate($path);
        if ($relative !== '') { return Local_Paths::resolve($root, $relative); }
        $real = realpath($root);
        if ($real === false) { throw new \RuntimeException('Invalid local restore target.'); }
        return str_replace('\\', '/', $real);
    }
}
