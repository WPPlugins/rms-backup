<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-runtime-locks.php';
require_once __DIR__ . '/class-local-paths.php';
require_once __DIR__ . '/class-site-paths.php';

/**
 * Class File_Scanner
 * 
 * Scans the WordPress installation for files that should be included in the backup.
 * Supports configurable exclusions and automatic filtering of live SQLite WAL/SHM files.
 */
class File_Scanner {
    /** @var array List of directory names or relative paths to exclude from scanning */
    private $exclusions;

    /** @var array<string, bool> Map of normalized absolute paths to exclude (e.g. live SQLite files handled via hot snapshot) */
    private $excluded_absolute_paths = [];

    /**
     * File_Scanner constructor.
     * Initializes the scan path and defaults for exclusions.
     *
     * @param array|string $custom_exclusions       Additional exclusions from settings.
     * @param array        $excluded_absolute_paths Normalized absolute paths to exclude.
     */
    public function __construct($custom_exclusions = [], array $excluded_absolute_paths = []) {
        $default_exclusions = [
            basename(RMS_BACKUP_UPLOAD_DIR),
            'wp-backup-pro-backups',
            'node_modules',
            '.git',
            '.svn',
            '.codegraph',
            '.DS_Store',
            'cache',
        ];

        if (is_string($custom_exclusions)) {
            $custom_exclusions = preg_split('/[\r\n,]+/', $custom_exclusions, -1, PREG_SPLIT_NO_EMPTY);
        }

        $merged = array_merge($default_exclusions, is_array($custom_exclusions) ? $custom_exclusions : []);
        $this->exclusions = array_values(array_unique(array_filter(array_map(function ($item) {
            return trim(wp_normalize_path((string) $item), '/ ');
        }, $merged))));

        foreach ($excluded_absolute_paths as $abs) {
            $norm = wp_normalize_path((string) $abs);
            if ($norm !== '') {
                $this->excluded_absolute_paths[$norm] = true;
                $real = realpath($norm);
                if ($real !== false) {
                    $this->excluded_absolute_paths[wp_normalize_path($real)] = true;
                }
            }
        }
    }

    /**
     * Checks whether a given normalized path or filename matches any exclusion rule.
     *
     * @param string $full_path     Normalized full path.
     * @param string $relative_path Archive path (standard WordPress layout).
     * @param string $filename      Base filename/directory name.
     * @return bool
     */
    private function is_excluded($full_path, $relative_path, $filename) {
        if (Runtime_Locks::contains($filename) || $this->is_secret_file($relative_path, $filename)) { return true; }
        if (isset($this->excluded_absolute_paths[$full_path])) {
            return true;
        }

        // Never copy transient SQLite WAL/SHM journals or AISEO canary probe files raw
        if (
            preg_match('/\.(sqlite|sqlite3|db)-(wal|shm|journal)$/i', $filename) ||
            strpos($filename, 'exposure-canary-') === 0
        ) {
            return true;
        }

        foreach ($this->exclusions as $exclusion) {
            if ($exclusion === '') {
                continue;
            }
            if ($filename === $exclusion || $relative_path === $exclusion || strpos($relative_path, $exclusion . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /** wp-config.php and its copies hold database credentials, keys and salts. */
    private function is_secret_file(string $relative_path, string $filename): bool {
        if (preg_match('/^[.#_]*wp-config\.php/i', $filename)) { return true; }
        // In the WordPress directory also renamed copies such as wp-config.bak.
        return strpos($relative_path, '/') === false && preg_match('/^[.#_]*wp-config(?!-sample\.php$)/i', $filename) === 1;
    }

    /** The current archive format has no namespace for ordinary files at these paths. */
    private static function assert_site_payload_path(string $relative_path): void {
        $folded = strtolower($relative_path);
        if ($folded === 'database.sql' || $folded === 'incremental-manifest.json' || strpos($folded, 'sqlite/') === 0) {
            throw new \RuntimeException(
                'Selected site file conflicts with a reserved backup payload: ' . $relative_path . // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
                '. Move/rename the site file or explicitly exclude it before retrying the file backup.'
            );
        }
    }

    /**
     * Scans the installation and returns a list of files.
     *
     * Every configured WordPress directory (see Site_Paths) is scanned under its
     * standard archive prefix, wherever it really is.
     *
     * @return array List of arrays with 'full_path' and 'relative_path' for each file.
     */
    public function get_files() {
        $files = [];
        $roots = Site_Paths::roots();
        if (!is_dir($roots['']) || !is_readable($roots[''])) {
            return $files;
        }

        $real_roots = [];
        foreach ($roots as $prefix => $directory) {
            $real = is_dir($directory) ? realpath($directory) : false;
            if ($real === false) { continue; }
            $real = rtrim(wp_normalize_path($real), '/');
            // Two settings may name one directory; it is stored once.
            if (!in_array($real, $real_roots, true)) { $real_roots[$prefix] = $real; }
        }

        $shadowed = [];
        foreach ($real_roots as $prefix => $root) {
            if ($prefix !== '' && $this->is_excluded_archive_path($prefix)) { continue; }
            if (!is_readable($root)) {
                throw new \RuntimeException('A WordPress directory cannot be read: ' . $prefix); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
            $base = $prefix === '' ? '' : $prefix . '/';
            $logical = static function (string $full_path) use ($root, $base): string {
                return $base . ltrim(substr($full_path, strlen($root)), '/');
            };
            $dir_iterator = new \RecursiveDirectoryIterator(
                $root,
                \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS
            );

            $filter_iterator = new \RecursiveCallbackFilterIterator(
                $dir_iterator,
                function ($current) use ($logical, $prefix, $roots, $real_roots, &$shadowed) {
                    /** @var \SplFileInfo $current */
                    // Skip symlinks and unreadable paths to avoid infinite loops and fatal errors
                    if ($current->isLink() || !$current->isReadable()) {
                        return false;
                    }

                    $full_path = wp_normalize_path($current->getPathname());
                    // Another root is scanned under its own prefix.
                    if ($current->isDir() && in_array($full_path, $real_roots, true)) { return false; }
                    $relative_path = $logical($full_path);

                    if ($this->is_excluded($full_path, $relative_path, $current->getFilename())) { return false; }
                    // An unused copy of a relocated directory (for example a leftover
                    // wp-content next to the configured one) would collide in the archive.
                    if (Site_Paths::owner($relative_path, $roots) !== $prefix) {
                        $shadowed[$relative_path] = true;
                        return false;
                    }
                    return true;
                }
            );

            $iterator = new \RecursiveIteratorIterator(
                $filter_iterator,
                \RecursiveIteratorIterator::LEAVES_ONLY,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );

            foreach ($iterator as $item) {
                /** @var \SplFileInfo $item */
                if ($item->isFile() && $item->isReadable()) {
                    $relative_path = $logical(wp_normalize_path($item->getPathname()));

                    // Never let an ordinary site file overwrite generated SQL/SQLite
                    // or be consumed as restore metadata. Do not silently omit it.
                    self::assert_site_payload_path($relative_path);

                    $files[] = [
                        'full_path' => $item->getPathname(),
                        'relative_path' => $relative_path,
                        'mtime' => (int) @$item->getMTime(),
                        'size' => (int) @$item->getSize(),
                    ];
                }
            }
        }

        if ($shadowed && class_exists(__NAMESPACE__ . '\\Logger')) {
            Logger::warn('Not included because WordPress is configured to use another directory: ' . implode(', ', array_keys($shadowed)));
        }

        return $files;
    }

    /** Applies the exclusion rules to every level of an archive path. */
    private function is_excluded_archive_path(string $relative): bool {
        $prefix = '';
        foreach (explode('/', $relative) as $segment) {
            $prefix = $prefix === '' ? $segment : $prefix . '/' . $segment;
            if ($this->is_excluded(wp_normalize_path(Site_Paths::path($prefix)), $prefix, $segment)) { return true; }
        }
        return false;
    }

    /**
     * Returns the path to the persistent incremental file index.
     *
     * @return string
     */
    public static function get_incremental_index_path() {
        return RMS_BACKUP_UPLOAD_DIR . '/incremental-index.json';
    }

    /**
     * Loads the baseline file index from the last full/incremental file backup.
     *
     * @return array{base_backup_id: string, updated_at: int, files: array<string, array{mtime: int, size: int}>}
     */
    public static function load_incremental_index() {
        $path = self::get_incremental_index_path();
        if (!is_file($path) || !is_readable($path)) {
            return [
                'base_backup_id' => '',
                'updated_at' => 0,
                'files' => [],
            ];
        }

        $data = json_decode((string) @file_get_contents($path), true);
        if (!is_array($data) || empty($data['files']) || !is_array($data['files'])) {
            return [
                'base_backup_id' => '',
                'updated_at' => 0,
                'files' => [],
            ];
        }

        return [
            'base_backup_id' => (string) ($data['base_backup_id'] ?? ''),
            'updated_at' => (int) ($data['updated_at'] ?? 0),
            'files' => $data['files'],
        ];
    }

    /**
     * Saves the current file state index as the new baseline for future incremental backups.
     *
     * @param string $backup_id   Backup ID that produced this snapshot.
     * @param array  $files_index Map of relative_path => ['mtime' => int, 'size' => int] or list of scanned file entries.
     * @return bool
     */
    public static function save_incremental_index($backup_id, array $files_index) {
        if (!file_exists(RMS_BACKUP_UPLOAD_DIR)) {
            wp_mkdir_p(RMS_BACKUP_UPLOAD_DIR);
        }

        $normalized_map = [];
        foreach ($files_index as $k => $v) {
            if (is_array($v) && isset($v['relative_path'])) {
                $rel = (string) $v['relative_path'];
                $normalized_map[$rel] = [
                    'mtime' => (int) ($v['mtime'] ?? @filemtime($v['full_path'] ?? '')),
                    'size' => (int) ($v['size'] ?? @filesize($v['full_path'] ?? '')),
                ];
            } elseif (is_string($k) && is_array($v)) {
                $normalized_map[$k] = [
                    'mtime' => (int) ($v['mtime'] ?? 0),
                    'size' => (int) ($v['size'] ?? 0),
                ];
            }
        }

        $payload = [
            'base_backup_id' => (string) $backup_id,
            'updated_at' => time(),
            'files' => $normalized_map,
        ];

        Local_Paths::write_json(RMS_BACKUP_UPLOAD_DIR, 'incremental-index.json', $payload, JSON_UNESCAPED_SLASHES);
        return true;
    }

    /**
     * Scans the installation and filters only new or modified files compared to the baseline index
     * (or since a specified Unix timestamp).
     *
     * @param int $since_timestamp Optional explicit Unix timestamp cutoff; if 0, uses saved incremental-index.json.
     * @return array{
     *   changed_files: array,
     *   deleted_files: array<string>,
     *   full_index: array<string, array{mtime: int, size: int}>,
     *   base_backup_id: string,
     *   is_initial_baseline: bool,
     *   total_scanned: int
     * }
     */
    public function get_incremental_files($since_timestamp = 0) {
        $all_files = $this->get_files();
        $baseline = self::load_incremental_index();
        $base_files = $baseline['files'];
        $has_baseline = !empty($base_files) || $since_timestamp > 0;

        $changed_files = [];
        $full_index = [];

        foreach ($all_files as $file) {
            $rel = $file['relative_path'];
            $mtime = (int) ($file['mtime'] ?? 0);
            $size = (int) ($file['size'] ?? 0);

            $full_index[$rel] = [
                'mtime' => $mtime,
                'size' => $size,
            ];

            if (!$has_baseline) {
                $changed_files[] = $file;
                continue;
            }

            if ($since_timestamp > 0) {
                if ($mtime >= $since_timestamp) {
                    $changed_files[] = $file;
                }
                continue;
            }

            if (
                !isset($base_files[$rel]) ||
                (int) ($base_files[$rel]['mtime'] ?? -1) !== $mtime ||
                (int) ($base_files[$rel]['size'] ?? -1) !== $size
            ) {
                $changed_files[] = $file;
            }
        }

        $deleted_files = [];
        if (!empty($base_files) && $since_timestamp <= 0) {
            foreach ($base_files as $rel => $_meta) {
                if (!isset($full_index[$rel]) && $this->is_confirmed_deletion((string) $rel)) {
                    $deleted_files[] = (string) $rel;
                }
            }
        }

        return [
            'changed_files' => $changed_files,
            'deleted_files' => $deleted_files,
            'full_index' => $full_index,
            'base_backup_id' => $baseline['base_backup_id'],
            'is_initial_baseline' => !$has_baseline,
            'total_scanned' => count($all_files),
        ];
    }

    /** Filtered or inaccessible paths are not evidence that a baseline file was deleted. */
    private function is_confirmed_deletion(string $relative): bool {
        $relative = wp_normalize_path($relative);
        if ($relative === '' || $relative[0] === '/' || strpos($relative, "\0") !== false || preg_match('/^[a-z]:/i', $relative)) {
            throw new \RuntimeException('Unsafe path in incremental baseline.');
        }
        foreach (explode('/', $relative) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') { throw new \RuntimeException('Unsafe path in incremental baseline.'); }
        }
        if ($this->is_excluded_archive_path($relative)) { return false; }
        [$parent, $below] = Site_Paths::locate($relative);
        if ($below === '') { return false; }
        foreach (explode('/', $below) as $segment) {
            if (!is_dir($parent) || !is_readable($parent) || (PHP_OS_FAMILY !== 'Windows' && !is_executable($parent))) { return false; }
            $path = rtrim($parent, '/') . '/' . $segment;
            clearstatcache(true, $path);
            $stat = @lstat($path);
            if ($stat === false) { return true; }
            if (is_link($path)) { return false; }
            $parent = $path;
        }
        return false;
    }
}
