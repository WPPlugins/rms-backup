<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-local-paths.php';

/**
 * Class Storage_Locator (RMS Backup)
 *
 * Archives are stored only inside the WordPress uploads directory returned by
 * wp_upload_dir(), in a plugin sub-directory named "rms-backup-<token>", where
 * <token> is 128 random bits generated once per site. A backup plugin has to
 * write archive files to disk; the uploads directory is the location WordPress
 * provides for plugin-generated files. Before any archive is written the
 * directory receives deny-all rules for Apache (.htaccess) and IIS (web.config)
 * plus an empty index.php. Archives are delivered only through the
 * capability- and nonce-checked admin download action. This edition performs
 * no HTTP requests.
 */
class Storage_Locator {
    /** @var string Option key for the random storage directory token. */
    const OPTION_STORAGE_TOKEN = 'rms_backup_storage_token';

    /** @var string|null Cached resolved storage directory */
    private static $resolved_dir = null;
    /** @var array<string,bool> Request-local setup results. */
    private static $permission_results = [];

    /**
     * Resolves the private archive directory inside wp_upload_dir().
     *
     * @return string Normalized path to the storage directory.
     */
    public static function get_storage_dir() {
        if (self::$resolved_dir !== null) {
            return self::$resolved_dir;
        }
        $uploads = wp_upload_dir(null, false);
        $dir = rtrim(wp_normalize_path((string) $uploads['basedir']), '/') . '/rms-backup-' . self::get_storage_token();
        self::ensure_directory_permissions($dir);
        self::$resolved_dir = $dir;
        return $dir;
    }

    /** Directory used by early development builds; migrated once into the current directory. */
    public static function legacy_directory(): string {
        $uploads = wp_upload_dir(null, false);
        return rtrim(wp_normalize_path((string) $uploads['basedir']), '/') . '/wp-backup-pro-backups';
    }

    /** True when the deny rules and index.php are present as regular files. */
    public static function has_guard_files(string $dir): bool {
        $dir = rtrim(wp_normalize_path($dir), '/');
        foreach (['index.php', '.htaccess', 'web.config'] as $name) {
            $path = $dir . '/' . $name;
            clearstatcache(true, $path);
            if (is_link($path) || !is_file($path)) { return false; }
        }
        return true;
    }

    /**
     * Resets internal cached resolved directory (used for testing and configuration changes).
     */
    public static function reset_cache() {
        self::$resolved_dir = null;
    }

    /**
     * Returns an unguessable 128-bit CSPRNG token for uploads-based fallback storage.
     *
     * @return string 32-character hexadecimal token.
     */
    public static function get_storage_token() {
        $token = function_exists('get_option') ? (string) get_option(self::OPTION_STORAGE_TOKEN, '') : '';
        if ('' === $token || 1 !== preg_match('/^[a-f0-9]{32}$/', $token)) {
            $token = bin2hex(random_bytes(16));
            if (function_exists('update_option')) {
                update_option(self::OPTION_STORAGE_TOKEN, $token, false);
            }
        }
        return $token;
    }

    /**
     * Options that locate this installation's archives. A database import replaces
     * the options table, so a restore captures them and writes them back.
     *
     * @return array<string, string>
     */
    public static function identity(): array {
        $identity = [self::OPTION_STORAGE_TOKEN => self::get_storage_token()];
        if (defined('self::OPTION_STORAGE_DIR') && function_exists('get_option')) {
            $directory = (string) get_option(constant('self::OPTION_STORAGE_DIR'), '');
            if ($directory !== '') { $identity[constant('self::OPTION_STORAGE_DIR')] = $directory; }
        }
        return $identity;
    }

    /** Writes the captured storage identity back after the options table changed. */
    public static function restore_identity(array $identity): void {
        if (!function_exists('update_option')) { return; }
        if (function_exists('wp_cache_flush')) { wp_cache_flush(); }
        foreach ($identity as $option => $value) { update_option($option, $value, false); }
    }

    /**
     * Enforces strict permissions (0700) and writes multi-layer webserver protection (.htaccess, web.config, index.php).
     *
     * @param string $dir Path to storage directory.
     * @return bool
     */
    public static function ensure_directory_permissions($dir) {
        if (!is_string($dir) || $dir === '' || strpos($dir, "\0") !== false) { return false; }
        $dir = rtrim(wp_normalize_path($dir), '/');
        self::$permission_results[$dir] = false;
        if ($dir === '' || is_link($dir)) { return false; }
        try {
            if (!file_exists($dir) && !@wp_mkdir_p($dir)) { return false; }
            if (!is_dir($dir) || !@Local_Paths::set_permissions($dir, 0700)) { return false; }
            $rules = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n";
            $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n";
            foreach (['index.php' => "<?php\n// Silence is golden.\n", '.htaccess' => $rules, 'web.config' => $xml] as $name => $contents) {
                if (!self::ensure_guard_file($dir . '/' . $name, $contents)) { return false; }
            }
            self::$permission_results[$dir] = true;
            return true;
        } catch (\Throwable $error) {
            return false;
        }
    }

    /** Preserve regular custom guards; never follow a leaf symlink or truncate incumbents. */
    private static function ensure_guard_file(string $path, string $contents): bool {
        clearstatcache(true, $path);
        if (is_link($path)) { return false; }
        if (file_exists($path)) { return is_file($path); }
        $stream = @fopen($path, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
        if (!$stream) { return false; }
        $complete = false;
        try {
            if (!@Local_Paths::set_permissions($path, 0600)) { return false; }
            $offset = 0; $length = strlen($contents);
            while ($offset < $length) {
                $written = fwrite($stream, substr($contents, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
                if ($written === false || $written === 0) { return false; }
                $offset += $written;
            }
            if (!fflush($stream)) { return false; }
            $closed = fclose($stream); $stream = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
            if (!$closed) { return false; }
            $complete = true;
            return true;
        } finally {
            try {
                if (is_resource($stream)) { fclose($stream); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
            } finally {
                if (!$complete) { @Local_Paths::delete_file($path); }
            }
        }
    }

    public static function register_admin_health(): void {
        add_action('admin_notices', [self::class, 'permission_notice']);
        add_action('network_admin_notices', [self::class, 'permission_notice']);
    }

    public static function local_protection_status(string $dir): ?bool {
        return self::$permission_results[rtrim(wp_normalize_path($dir), '/')] ?? null;
    }

    /** Warn only on this plugin's page and only about a failed local setup in this request. */
    public static function permission_notice(): void {
        $capability = is_multisite() ? 'manage_network_options' : 'manage_options';
        if (!current_user_can($capability) || !defined('RMS_BACKUP_UPLOAD_DIR')) { return; }
        $screen = get_current_screen();
        if (!$screen || !in_array($screen->id, ['toplevel_page_rms-backup', 'toplevel_page_rms-backup-network', 'tools_page_rms-backup', 'toplevel_page_rms-backup', 'toplevel_page_rms-backup-network'], true)) { return; }
        $dir = rtrim(wp_normalize_path(RMS_BACKUP_UPLOAD_DIR), '/');
        if (self::local_protection_status($dir) !== false) { return; }
        echo '<div class="notice notice-warning"><p>' . esc_html__('Local backup-storage protection could not be configured. Check directory permissions and symbolic links for index.php, .htaccess and web.config. Existing custom files were not overwritten. HTTP protection must be checked separately.', 'rms-backup') . '</p></div>';
    }

    public static function migrate_legacy_backups(int $file_limit = 0) {
        $summary = [
            'migrated_count' => 0,
            'failed_count' => 0,
            'errors' => [],
            'pending' => false,
        ];
        $processed = 0;

        $legacy_dir = self::legacy_directory();

        if (!is_dir($legacy_dir) || is_link($legacy_dir)) {
            return $summary;
        }

        $target_storage = self::get_storage_dir();
        try { Local_Paths::require_storage_guards($target_storage); }
        catch (\Throwable $error) {
            $summary['failed_count']++;
            $summary['errors'][] = $error->getMessage();
            return $summary;
        }
        if (wp_normalize_path(realpath($legacy_dir) ?: $legacy_dir) === wp_normalize_path(realpath($target_storage) ?: $target_storage)) {
            return $summary;
        }

        $items = glob($legacy_dir . '/*');
        if (empty($items)) {
            @Local_Paths::remove_empty_directory($legacy_dir);
            return $summary;
        }

        foreach ($items as $item) {
            $base_name = basename($item);
            if (in_array($base_name, ['.', '..', '.htaccess', 'web.config', 'index.php', 'backup.lock', 'sqlite-restore.lock'], true)) {
                continue;
            }

            if (is_dir($item) && !is_link($item)) {
                $published_folder = $target_storage . '/' . $base_name;
                // Bounded background passes must not expose an incomplete archive.
                $dest_folder = $file_limit > 0 ? $target_storage . '/.legacy-import-' . hash('sha256', $base_name) : $published_folder;
                if ($file_limit > 0 && (file_exists($published_folder) || is_link($published_folder))) {
                    $summary['failed_count']++;
                    $summary['errors'][] = 'Existing archive directory retained; resolve legacy conflict: ' . $base_name;
                    continue;
                }
                if (is_link($dest_folder) || (file_exists($dest_folder) && !is_dir($dest_folder))) {
                    $summary['failed_count']++;
                    $summary['errors'][] = 'Legacy migration destination is not a safe directory: ' . $base_name;
                    continue;
                }
                $created_folder = false;
                if (!file_exists($dest_folder)) {
                    if (!@mkdir($dest_folder, 0700)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Reserves one new private (0700) directory and must fail if it already exists; wp_mkdir_p() succeeds on existing directories.
                        $summary['failed_count']++;
                        $summary['errors'][] = 'Cannot reserve legacy migration directory: ' . $base_name;
                        continue;
                    }
                    $created_folder = true;
                }
                if ($file_limit > 0) {
                    $owner = hash('sha256', wp_normalize_path(realpath($item) ?: $item));
                    $marker = $dest_folder . '/.legacy-source';
                    try {
                        if ($created_folder) { Local_Paths::write_text($dest_folder, '.legacy-source', $owner); }
                        $stored_owner = !is_link($marker) && is_file($marker) ? @file_get_contents($marker, false, null, 0, 65) : false;
                        if (!is_string($stored_owner) || !hash_equals($owner, $stored_owner)) { throw new \RuntimeException('Legacy staging ownership mismatch.'); }
                    } catch (\Throwable $error) {
                        $summary['failed_count']++;
                        $summary['errors'][] = $error->getMessage();
                        continue;
                    }
                }

                $files = glob($item . '/*') ?: [];
                $folder_ok = true;

                foreach ($files as $f) {
                    if (!is_file($f) || is_link($f)) {
                        $folder_ok = false;
                        $summary['errors'][] = 'Unsupported legacy entry retained: ' . basename($f);
                        continue;
                    }
                    $f_name = basename($f);
                    $dest_file = $dest_folder . '/' . $f_name;

                    if ($file_limit > 0 && $processed >= $file_limit) { $summary['pending'] = true; return $summary; }
                    $processed++;
                    try {
                        self::migrate_legacy_file($f, $dest_file);
                    } catch (\Throwable $error) {
                        $folder_ok = false;
                        $summary['errors'][] = $error->getMessage();
                        break;
                    }
                }

                if ($folder_ok) {
                    if ($file_limit > 0 && !@rename($dest_folder, $published_folder)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
                        $summary['failed_count']++;
                        $summary['errors'][] = 'Cannot publish completed legacy archive: ' . $base_name;
                        continue;
                    }
                    if (@Local_Paths::remove_empty_directory($item)) {
                        $summary['migrated_count']++;
                    } else {
                        $summary['failed_count']++;
                        $summary['errors'][] = 'Legacy directory contains retained entries: ' . $base_name;
                    }
                } else {
                    $summary['failed_count']++;
                }
            } elseif (is_file($item) && !is_link($item)) {
                // Move root files like incremental-index.json or backup.log
                $dest_file = $target_storage . '/' . $base_name;
                if ($file_limit > 0 && $processed >= $file_limit) { $summary['pending'] = true; return $summary; }
                $processed++;
                try {
                    self::migrate_legacy_file($item, $dest_file);
                } catch (\Throwable $error) {
                    $summary['failed_count']++;
                    $summary['errors'][] = $error->getMessage();
                }
            }
        }

        // If legacy folder is empty (or contains only guards), clean it up
        $entries = is_dir($legacy_dir) ? (scandir($legacy_dir) ?: []) : [];
        $remaining = [];
        foreach ($entries as $entry) {
            if ('.' === $entry || '..' === $entry) {
                continue;
            }
            $remaining[] = $entry;
        }

        $only_guards = true;
        foreach ($remaining as $rem) {
            if (!in_array($rem, ['.htaccess', 'web.config', 'index.php'], true)) {
                $only_guards = false;
                break;
            }
        }
        if ($only_guards) {
            foreach ($remaining as $rem) {
                @Local_Paths::delete_file($legacy_dir . '/' . $rem);
            }
            @Local_Paths::remove_empty_directory($legacy_dir);
        }

        return $summary;
    }

    /** Never truncate an incumbent destination; equal copies allow retry after unlink failure. */
    private static function migrate_legacy_file(string $source, string $destination): void {
        if (is_link($destination) || (file_exists($destination) && !is_file($destination))) {
            throw new \RuntimeException('Unsafe legacy migration destination: ' . basename($destination)); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        $source_hash = @hash_file('sha256', $source);
        if (!is_string($source_hash)) { throw new \RuntimeException('Cannot hash legacy source.'); }
        if (is_file($destination)) {
            $destination_hash = @hash_file('sha256', $destination);
            if (!is_string($destination_hash) || !hash_equals($source_hash, $destination_hash)) {
                throw new \RuntimeException('Conflicting legacy destination retained: ' . basename($destination)); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
        } else {
            $input = @fopen($source, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
            if (!$input) { throw new \RuntimeException('Cannot open legacy source.'); }
            $output = null;
            $owned = false;
            $verified = false;
            $primary = null;
            try {
                $output = @fopen($destination, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
                if (!$output) { throw new \RuntimeException('Cannot exclusively create legacy destination.'); }
                $owned = true;
                if (!@Local_Paths::set_permissions($destination, 0600)) { throw new \RuntimeException('Cannot protect legacy destination.'); }
                $stat = fstat($input);
                $copied = stream_copy_to_stream($input, $output);
                if (!$stat || $copied === false || $copied !== $stat['size'] || !fflush($output)) {
                    throw new \RuntimeException('Legacy copy is incomplete.');
                }
                $closed = fclose($output); $output = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
                if (!$closed) { throw new \RuntimeException('Cannot close legacy copy.'); }
                $destination_hash = @hash_file('sha256', $destination);
                if (!is_string($destination_hash) || !hash_equals($source_hash, $destination_hash)) {
                    throw new \RuntimeException('Legacy copy checksum mismatch.');
                }
                $verified = true;
            } catch (\Throwable $error) { $primary = $error; throw $error; }
            finally {
                $failure = null;
                foreach ([$input, $output] as $stream) {
                    try { if (is_resource($stream) && !fclose($stream)) { throw new \RuntimeException('Cannot close legacy copy stream.'); } } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation of protection files and checksum-verified legacy archive copies; never truncates existing files.
                    catch (\Throwable $close_error) { $failure = $failure ?? $close_error; }
                }
                try {
                    if ($owned && !$verified && !Local_Paths::delete_file($destination)) { throw new \RuntimeException('Cannot remove incomplete legacy copy.'); }
                } catch (\Throwable $cleanup_error) { $failure = $failure ?? $cleanup_error; }
                if ($primary === null && $failure !== null) { throw $failure; }
            }
        }
        // Recheck the source before removal; arbitrary external writers still require quiescence.
        $current_hash = @hash_file('sha256', $source);
        if (!is_string($current_hash) || !hash_equals($source_hash, $current_hash) || !@Local_Paths::delete_file($source)) {
            throw new \RuntimeException('Legacy source retained; removal incomplete.');
        }
    }

    /**
     * After a root WP-CLI command, give everything in the store to the owner of
     * wp-content so the site user can list, verify and restore those backups.
     */
    public static function hand_over_to_site_owner(): void {
        if (!Local_Paths::running_as_root() || null === self::$resolved_dir || !defined('WP_CONTENT_DIR')) { return; }
        $root = self::$resolved_dir;
        if (is_link($root) || !is_dir($root)) { return; }
        try {
            Local_Paths::adopt_owner($root, WP_CONTENT_DIR);
            $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
            foreach ($iterator as $entry) {
                if ($entry->isLink()) { continue; }
                Local_Paths::adopt_owner($entry->getPathname(), WP_CONTENT_DIR);
            }
        } catch (\Throwable $error) {
            return;
        }
    }
}
