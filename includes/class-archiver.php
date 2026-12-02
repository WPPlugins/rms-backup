<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-local-paths.php';

/**
 * Class Archiver
 * 
 * Handles the creation of backup archives.
 * Supports splitting large backups into multiple ZIP parts based on size limits.
 */
class Archiver {
    /** Validate a selected source before queuing its deferred ZIP read. */
    public static function source_size(string $full_path, string $relative_path): int {
        $relative_path = str_replace('\\', '/', $relative_path);
        if ($relative_path === '' || $relative_path[0] === '/' || strpos($relative_path, "\0") !== false || preg_match('/^[a-z]:/i', $relative_path)) {
            throw new \RuntimeException('Invalid ZIP entry path.');
        }
        foreach (explode('/', $relative_path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') { throw new \RuntimeException('Invalid ZIP entry path.'); }
        }
        clearstatcache(true, $full_path);
        if (is_link($full_path) || !is_file($full_path) || !is_readable($full_path)) {
            throw new \RuntimeException('Selected backup source is missing, unreadable or not a regular file.');
        }
        $size = filesize($full_path);
        if ($size === false) { throw new \RuntimeException('Cannot determine selected backup source size.'); }
        return $size;
    }
    /** @var int Maximum number of files to queue before flushing ZipArchive to avoid ulimit exhaustion */
    private const BATCH_FILE_LIMIT = 200;

    /** @var string Path to the temporary directory for the current backup */
    private $temp_dir;

    /** @var int The maximum size of each archive part in bytes */
    private $split_limit;

    /** @var int Index of the current archive part being created */
    private $current_part = 1;

    /** @var \ZipArchive|null The current active ZipArchive instance */
    private $current_zip = null;

    /** @var string Path to the current ZIP file */
    private $current_zip_path = '';

    /** @var int The total uncompressed size of files added to the current part */
    private $current_size = 0;

    /** @var int Number of files added to the current part since last open */
    private $files_in_batch = 0;

    /** @var int Total files added to the current part */
    private $files_in_part = 0;

    /** @var array List of created archive parts (full paths) */
    private $parts_created = [];
    /** A failed writer must never later report a partial archive as complete. */
    private $failed = false;

    /**
     * Archiver constructor.
     * 
     * @param string $temp_dir Path to the current backup's temporary directory.
     * @param int $split_limit Maximum size per part in bytes.
     * @throws \RuntimeException If ZipArchive extension is not available.
     */
    public function __construct($temp_dir, $split_limit) {
        if (!class_exists('\\ZipArchive')) {
            throw new \RuntimeException(__('PHP ZipArchive extension is required but not installed.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $this->temp_dir = rtrim($temp_dir, '/\\');
        $this->split_limit = max(1024 * 1024, (int) $split_limit); // Minimum 1MB
        $this->open_new_part();
    }

    /**
     * Opens a new ZIP archive part.
     *
     * @throws \RuntimeException If the ZIP file cannot be opened.
     */
    private function open_new_part() {
        $this->current_zip_path = $this->temp_dir . '/backup_part' . $this->current_part . '.zip';
        clearstatcache(true, $this->current_zip_path);
        if (file_exists($this->current_zip_path) || is_link($this->current_zip_path)) {
            throw new \RuntimeException('Refusing to replace an existing ZIP archive part.');
        }
        $zip = new \ZipArchive();
        $res = $zip->open($this->current_zip_path, \ZipArchive::CREATE | \ZipArchive::EXCL);
        if ($res !== true) {
            throw new \RuntimeException(
                sprintf(/* translators: 1: archive filename; 2: ZIP error code. */ __('Failed to create ZIP archive part: %1$s (Error code: %2$s)', 'rms-backup'), basename($this->current_zip_path), (string) $res) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            );
        }
        $this->current_zip = $zip;
        $this->current_size = 0;
        $this->files_in_batch = 0;
        $this->files_in_part = 0;
    }

    /**
     * Flushes the current ZipArchive to disk and reopens it to release file descriptors.
     *
     * @throws \RuntimeException If closing or reopening fails.
     */
    private function flush_current_part() {
        if (!$this->current_zip) {
            return;
        }
        $zip = $this->current_zip;
        $this->current_zip = null;
        if (!$zip->close()) {
            throw new \RuntimeException(
                sprintf(/* translators: Archive filename. */ __('Failed to write ZIP archive part to disk: %s', 'rms-backup'), basename($this->current_zip_path)) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            );
        }
        $zip = new \ZipArchive();
        $res = $zip->open($this->current_zip_path);
        if ($res !== true) {
            throw new \RuntimeException(
                sprintf(/* translators: Archive filename. */ __('Failed to reopen ZIP archive part: %s', 'rms-backup'), basename($this->current_zip_path)) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            );
        }
        $this->current_zip = $zip;
        $this->files_in_batch = 0;
    }

    /**
     * Adds a file to the current archive part.
     * If adding the file would exceed the split limit, a new part is started.
     * 
     * @param string $full_path Absolute path to the source file.
     * @param string $relative_path Path inside the ZIP archive.
     * @throws \RuntimeException If closing or opening a part fails.
     */
    public function add_file($full_path, $relative_path) {
        if ($this->failed) { throw new \RuntimeException('Archive writer previously failed; create a new backup.'); }
        $file_size = self::source_size($full_path, $relative_path);
        if (!$this->current_zip) { throw new \RuntimeException('Cannot add files to a closed archive.'); }
        try {
        // If this file would exceed the split limit and the current part already has files, rotate to a new part
        if ($this->current_size + $file_size > $this->split_limit && $this->files_in_part > 0) {
            $zip = $this->current_zip;
            $this->current_zip = null;
            if (!$zip->close()) {
                throw new \RuntimeException(
                    sprintf(/* translators: Archive filename. */ __('Failed to finalize ZIP archive part: %s', 'rms-backup'), basename($this->current_zip_path))
                );
            }
            $this->parts_created[] = $this->current_zip_path;
            $this->current_part++;
            $this->open_new_part();
        } elseif ($this->files_in_batch >= self::BATCH_FILE_LIMIT) {
            $this->flush_current_part();
        }

        $normalized_rel_path = str_replace('\\', '/', $relative_path);
        if ($this->current_zip->addFile($full_path, $normalized_rel_path)) {
            $this->current_size += $file_size;
            $this->files_in_batch++;
            $this->files_in_part++;
        } else {
            throw new \RuntimeException('Failed to queue selected file in ZIP archive.');
        }
        } catch (\Throwable $error) {
            $this->failed = true;
            throw $error;
        }
    }

    /**
     * Closes the final archive part.
     * 
     * @return array List of all created ZIP part paths.
     * @throws \RuntimeException If closing the final archive part fails.
     */
    public function close() {
        if ($this->failed) { throw new \RuntimeException('Archive writer previously failed; create a new backup.'); }
        try {
        if ($this->current_zip) {
            $zip = $this->current_zip;
            $this->current_zip = null;
            $closed = $zip->close();
            if (!$closed) {
                throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Failed to finalize ZIP archive part: %s', 'rms-backup'), basename($this->current_zip_path)));
            }

            if ($this->files_in_part > 0) {
                $this->parts_created[] = $this->current_zip_path;
            } elseif (file_exists($this->current_zip_path)) {
                if (!Local_Paths::delete_file($this->current_zip_path)) { throw new \RuntimeException('Cannot remove empty ZIP archive part.'); }
            }
        }
        return $this->parts_created;
        } catch (\Throwable $error) {
            $this->failed = true;
            throw $error;
        }
    }
}
