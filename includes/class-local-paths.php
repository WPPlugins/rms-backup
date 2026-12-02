<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Local restore targets. Reject existing descendant symlinks; no openat/no-follow race guarantee. */
final class Local_Paths {
    public const METADATA_LIMIT = 2097152;
    private static $filesystem;

    /** Try every owned cleanup action without hiding the operation's original error. */
    private static function cleanup_streams(array $streams, ?string $temporary, ?\Throwable $primary): void {
        $failure = null;
        foreach ($streams as $stream) {
            try {
                if (is_resource($stream) && !fclose($stream)) { throw new \RuntimeException('Cannot close local file stream.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
            } catch (\Throwable $error) { $failure = $failure ?? $error; }
        }
        try {
            if ($temporary !== null && is_file($temporary) && !self::delete_file($temporary)) {
                throw new \RuntimeException('Cannot remove incomplete local output.');
            }
        } catch (\Throwable $error) { $failure = $failure ?? $error; }
        if ($primary === null && $failure !== null) { throw $failure; }
    }

    /** Never remove a directory symlink or recurse into an unexpected child. */
    public static function remove_empty_directory(string $path): bool {
        if ('' === $path || false !== strpos($path, "\0")) { return false; }
        clearstatcache(true, $path);
        if (is_link($path) || !is_dir($path)) { return false; }
        if (defined('WPINC')) {
            $removed = self::filesystem()->rmdir($path, false);
        } else {
            if (PHP_SAPI !== 'cli') { return false; }
            $removed = rmdir($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
        }
        clearstatcache(true, $path);
        return $removed && !is_link($path) && !file_exists($path);
    }

    /**
     * Whether this process runs as root and can hand files to other users.
     *
     * WP-CLI is often run as root on panels such as aaPanel while PHP-FPM runs
     * as the site user; files created by root are then unwritable for the site.
     */
    public static function running_as_root(): bool {
        return function_exists('posix_geteuid') && 0 === posix_geteuid() && function_exists('chown') && function_exists('chgrp');
    }

    /**
     * Give a path the owner and group of a reference path; only when running as root.
     * Never follows symlinks. Returns true when nothing needed to change.
     */
    public static function adopt_owner(string $path, string $reference): bool {
        if (!self::running_as_root() || '' === $path || '' === $reference || false !== strpos($path . $reference, "\0")) { return true; }
        clearstatcache(true, $path);
        clearstatcache(true, $reference);
        if (is_link($path) || !file_exists($path) || !file_exists($reference)) { return false; }
        $uid = fileowner($reference);
        $gid = filegroup($reference);
        if (false === $uid || false === $gid) { return false; }
        $ok = true;
        if (defined('WPINC')) {
            // The direct filesystem passes numeric ids straight to PHP.
            if (fileowner($path) !== $uid) { $ok = self::filesystem()->chown($path, $uid) && $ok; }
            if (filegroup($path) !== $gid) { $ok = self::filesystem()->chgrp($path, $gid) && $ok; }
        } else {
            if (fileowner($path) !== $uid) { $ok = chown($path, $uid) && $ok; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chown -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
            if (filegroup($path) !== $gid) { $ok = chgrp($path, $gid) && $ok; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chgrp -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
        }
        clearstatcache(true, $path);
        return $ok;
    }

    /** Core performs platform-specific writability checks on Windows. */
    public static function is_writable(string $path): bool {
        if ('' === $path || false !== strpos($path, "\0")) { return false; }
        if (function_exists('wp_is_writable')) { return wp_is_writable($path); }
        return PHP_SAPI === 'cli' && is_writable($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
    }

    private static function filesystem(): \WP_Filesystem_Direct {
        if (null === self::$filesystem) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
            self::$filesystem = new \WP_Filesystem_Direct(null);
        }
        return self::$filesystem;
    }

    /** Delete one local leaf only. Never recurse, follow a symlink, or remove a directory. */
    public static function delete_file(string $path): bool {
        if ('' === $path || false !== strpos($path, "\0")) { return false; }
        clearstatcache(true, $path);
        if (!is_link($path) && !is_file($path)) { return false; }
        if (defined('WPINC')) {
            $deleted = self::filesystem()->delete($path, false, 'f');
        } else {
            if (PHP_SAPI !== 'cli') { return false; }
            $deleted = unlink($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
        }
        clearstatcache(true, $path);
        return $deleted && !is_link($path) && !file_exists($path);
    }

    /** Local snapshots require local inode semantics, never an FTP filesystem adapter. */
    public static function set_permissions(string $path, int $mode): bool {
        if ('' === $path || false !== strpos($path, "\0") || $mode < 1 || $mode > 0777) { return false; }
        clearstatcache(true, $path);
        if (is_link($path) || !file_exists($path)) { return false; }
        if (defined('WPINC')) {
            $changed = self::filesystem()->chmod($path, $mode, false);
        } else {
            // Standalone disaster recovery runs without a WordPress installation.
            if (PHP_SAPI !== 'cli') { return false; }
            $changed = chmod($path, $mode); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
        }
        clearstatcache(true, $path);
        $verified = $changed && !is_link($path) && (fileperms($path) & 0777) === $mode;
        // Do not leave a cached zero-byte size before SQLite fills a new destination.
        clearstatcache(true, $path);
        return $verified;
    }

    /**
     * Confirms that archive storage has its web server deny rules and index.php.
     * Existing custom files are never overwritten, so their content is checked:
     * a rule file that does not deny access does not count as protection.
     *
     * @throws \RuntimeException If protection cannot be confirmed.
     */
    public static function require_storage_guards(string $dir): void {
        require_once __DIR__ . '/class-storage-locator.php';
        $dir = rtrim(str_replace('\\', '/', $dir), '/');
        $protected = Storage_Locator::ensure_directory_permissions($dir);
        $rules = [
            '.htaccess' => '/^[ \t]*(Require[ \t]+all[ \t]+denied|Deny[ \t]+from[ \t]+all)[ \t\r]*$/mi',
            'web.config' => '/<deny[ \t]+users="\*"/i',
            'index.php' => '//',
        ];
        foreach ($rules as $name => $pattern) {
            $path = $dir . '/' . $name;
            clearstatcache(true, $path);
            $contents = !is_link($path) && is_file($path) ? file_get_contents($path, false, null, 0, 65536) : false;
            if (!is_string($contents) || preg_match($pattern, $contents) !== 1) { $protected = false; break; }
        }
        if (!$protected) {
            throw new \RuntimeException('Backup storage protection files (.htaccess, web.config, index.php) are missing or do not deny access. Check that the uploads directory is writable.');
        }
    }

    /**
     * Allocates a temporary file inside protected backup storage. Decrypted archive
     * data never leaves it for the shared system temporary directory.
     *
     * @return string|false Path, or false (like tempnam) when it cannot be private.
     */
    public static function private_temporary_file(string $prefix) {
        if (!defined('RMS_BACKUP_UPLOAD_DIR')) { return false; }
        try {
            self::require_storage_guards(RMS_BACKUP_UPLOAD_DIR);
            $directory = self::directory(RMS_BACKUP_UPLOAD_DIR, 'tmp');
            if (!is_file($directory . '/index.php')) { self::write_text($directory, 'index.php', "<?php\n// Silence is golden.\n"); }
        } catch (\RuntimeException $error) {
            return false;
        }
        $path = @tempnam($directory, $prefix);
        // tempnam() silently falls back to the system directory when it cannot write.
        if (is_string($path) && realpath(dirname($path)) !== realpath($directory)) {
            self::delete_file($path);
            return false;
        }
        return $path;
    }

    /** Bound decompression of archive control documents before JSON decoding. */
    public static function read_zip_json(\ZipArchive $zip, string $name, int $limit = self::METADATA_LIMIT): array {
        $stat = $zip->statName($name);
        if ($limit < 1 || !is_array($stat) || !isset($stat['size']) || $stat['size'] > $limit) {
            throw new \RuntimeException('Archive metadata is missing or exceeds the supported size.');
        }
        $stream = $zip->getStream($name);
        if (!$stream) { throw new \RuntimeException('Cannot read archive metadata.'); }
        $primary = null;
        try {
            $raw = stream_get_contents($stream, $limit + 1);
            if ($raw === false || strlen($raw) > $limit || strlen($raw) !== (int) $stat['size']) {
                throw new \RuntimeException('Archive metadata is incomplete or oversized.');
            }
            $value = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
            if (!is_array($value)) { throw new \RuntimeException('Archive metadata must be a JSON object or array.'); }
            return $value;
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::cleanup_streams([$stream], null, $primary); }
    }

    /** Generated and imported control documents share the same ceiling. */
    public static function write_metadata_json(string $root, string $relative, $value, int $flags = 0): void {
        $json = json_encode($value, $flags | JSON_THROW_ON_ERROR, 64);
        if (strlen($json) > self::METADATA_LIMIT) { throw new \RuntimeException('Backup metadata exceeds the supported size.'); }
        self::write_text($root, $relative, $json);
    }

    /** Bounded metadata read; invalid/oversized/symlinked files are not usable manifests. */
    public static function read_json(string $path, int $limit = 2097152): ?array {
        clearstatcache(true, $path);
        if ($limit < 1 || is_link($path) || !is_file($path)) { return null; }
        $raw = @file_get_contents($path, false, null, 0, $limit + 1);
        if ($raw === false || strlen($raw) > $limit) { return null; }
        $decoded = json_decode($raw, true, 64);
        return json_last_error() === JSON_ERROR_NONE && is_array($decoded) ? $decoded : null;
    }

    /** Open a regular confined file once, before HTTP headers are sent. */
    public static function open_read(string $root, string $relative): array {
        $target = self::resolve($root, $relative);
        if (!is_file($target)) { throw new \RuntimeException('Download target is not a regular file.'); }
        $stream = @fopen($target, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
        if (!$stream) { throw new \RuntimeException('Cannot open download target.'); }
        try {
            self::resolve($root, $relative);
            $opened = fstat($stream);
            clearstatcache(true, $target);
            $current = @stat($target);
            if (!$opened || !$current || ($opened['mode'] & 0170000) !== 0100000
                || $opened['ino'] !== $current['ino'] || $opened['dev'] !== $current['dev']) {
                throw new \RuntimeException('Download target changed during open.');
            }
            return ['stream' => $stream, 'size' => $opened['size']];
        } catch (\Throwable $e) { fclose($stream); throw $e; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
    }

    /** Publish complete JSON or leave the previous generation intact. */
    public static function write_json(string $root, string $relative, $value, int $flags = 0): void {
        $json = json_encode($value, $flags | JSON_THROW_ON_ERROR);
        self::write_text($root, $relative, $json);
    }

    /** Checked atomic publication for generated control files as well as JSON. */
    public static function write_text(string $root, string $relative, string $json): void {
        $target = self::resolve($root, $relative);
        $temporary = $target . '.wpbp-partial-' . bin2hex(random_bytes(8));
        $output = @fopen($temporary, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
        $owns_temporary = is_resource($output);
        $primary = null;
        try {
            if (!$output || !self::set_permissions($temporary, 0600)) { throw new \RuntimeException('Cannot create private JSON output.'); }
            $offset = 0;
            $length = strlen($json);
            while ($offset < $length) {
                $written = fwrite($output, substr($json, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
                if (false === $written || 0 === $written) { throw new \RuntimeException('JSON write is incomplete.'); }
                $offset += $written;
            }
            if (!fflush($output) || (function_exists('fsync') && !fsync($output))) { throw new \RuntimeException('Cannot flush JSON output.'); }
            $closed = fclose($output); $output = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
            if (!$closed) { throw new \RuntimeException('Cannot close JSON output.'); }
            // Plugin-generated status, maintenance and metadata files always take their
            // directory's owner, so one earlier root run cannot keep them root-owned.
            if (!self::adopt_owner($temporary, dirname($target))) { throw new \RuntimeException('Cannot hand a control file to its directory owner.'); }
            self::resolve($root, $relative);
            if (!rename($temporary, $target)) { throw new \RuntimeException('Cannot publish JSON output.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
            $owns_temporary = false;
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::cleanup_streams([$output], $owns_temporary ? $temporary : null, $primary); }
    }

    public static function resolve(string $root, string $relative): string {
        $root = realpath($root);
        $relative = str_replace('\\', '/', $relative);
        if (false === $root || !is_dir($root) || '' === $relative || false !== strpos($relative, "\0") || '/' === $relative[0] || preg_match('/^[a-z]:/i', $relative)) {
            throw new \RuntimeException('Invalid local restore target.');
        }
        $parts = explode('/', rtrim($relative, '/'));
        $current = rtrim(str_replace('\\', '/', $root), '/');
        foreach ($parts as $index => $part) {
            if ('' === $part || '.' === $part || '..' === $part) { throw new \RuntimeException('Invalid restore path segment.'); }
            $current .= '/' . $part;
            if (is_link($current)) { throw new \RuntimeException('Restore target contains a symbolic link.'); }
            if ($index < count($parts) - 1 && file_exists($current) && !is_dir($current)) { throw new \RuntimeException('Restore parent is not a directory.'); }
        }
        return $current;
    }

    public static function directory(string $root, string $relative): string {
        $target = self::resolve($root, $relative);
        if (!is_dir($target)) {
            // Remember which levels are new so each can take its parent's owner.
            $missing = [];
            for ($level = $target; !file_exists($level) && dirname($level) !== $level; $level = dirname($level)) {
                array_unshift($missing, $level);
            }
            $created = function_exists('wp_mkdir_p') ? wp_mkdir_p($target) : mkdir($target, 0755, true); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Fallback only when WordPress is not loaded; inside WordPress the WP_Filesystem_Direct branch above is used.
            if (!$created) { throw new \RuntimeException('Cannot create restore directory.'); }
            foreach ($missing as $level) {
                if (!self::adopt_owner($level, dirname($level))) { throw new \RuntimeException('Cannot hand a restored directory to its parent owner.'); }
            }
        }
        return self::resolve($root, $relative);
    }

    /** Atomic per-file publication, with exact byte-count and flush checks. */
    public static function write_entry(\ZipArchive $zip, string $entry, string $root, string $relative, int $mode = 0644): void {
        $target = self::resolve($root, $relative);
        $parent = dirname(str_replace('\\', '/', $relative));
        if ('.' !== $parent) { self::directory($root, $parent); }
        $target = self::resolve($root, $relative);
        if (is_dir($target)) { throw new \RuntimeException('Cannot replace a directory with a file.'); }
        $metadata = $zip->statName($entry);
        if (!is_array($metadata) || !isset($metadata['size'], $metadata['crc']) || !is_int($metadata['size']) || $metadata['size'] < 0) { throw new \RuntimeException('Archive entry metadata is unavailable.'); }
        $temporary = $target . '.wpbp-partial-' . bin2hex(random_bytes(8));
        $input = $zip->getStream($entry);
        if (!$input) { throw new \RuntimeException('Cannot open archive entry.'); }
        $output = null; $primary = null; $owns_temporary = false;
        try {
            $output = @fopen($temporary, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
            $owns_temporary = is_resource($output);
            if (!$output || !self::set_permissions($temporary, 0600)) { throw new \RuntimeException('Cannot open private restore output.'); }
            $copied = 0; $crc = hash_init('crc32b');
            while (!feof($input)) {
                $chunk = fread($input, 65536); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
                if ($chunk === false || ($chunk === '' && !feof($input))) { throw new \RuntimeException('Cannot read restore entry.'); }
                $copied += strlen($chunk);
                if ($copied > $metadata['size']) { throw new \RuntimeException('Restore entry exceeds its declared size.'); }
                hash_update($crc, $chunk);
                $offset = 0; $length = strlen($chunk);
                while ($offset < $length) {
                    $written = fwrite($output, substr($chunk, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
                    if ($written === false || $written === 0) { throw new \RuntimeException('Restore entry write is incomplete.'); }
                    $offset += $written;
                }
            }
            $expected_crc = sprintf('%08x', $metadata['crc'] & 0xffffffff);
            if ($copied !== $metadata['size'] || hash_final($crc) !== $expected_crc || !fflush($output)) { throw new \RuntimeException('Restore entry copy is incomplete or corrupt.'); }
            $closed = fclose($input); $input = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
            if (!$closed) { throw new \RuntimeException('Cannot close restore input.'); }
            $closed = fclose($output); $output = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Exclusive (x-mode) creation and chunked copy, then atomic rename in the same directory; WP_Filesystem has no stream or exclusive-create API.
            if (!$closed || !self::set_permissions($temporary, $mode & 0777)) { throw new \RuntimeException('Cannot finalize restore output.'); }
            // Keep the owner of a replaced file; a new file takes its directory's owner.
            clearstatcache(true, $target);
            if (!self::adopt_owner($temporary, file_exists($target) ? $target : dirname($target))) { throw new \RuntimeException('Cannot keep the owner of a restored file.'); }
            self::resolve($root, $relative);
            if (!rename($temporary, $target)) { throw new \RuntimeException('Cannot publish restored file.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
            $owns_temporary = false;
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::cleanup_streams([$input, $output], $owns_temporary ? $temporary : null, $primary); }
    }
}
