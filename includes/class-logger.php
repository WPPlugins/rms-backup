<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Class Logger
 *
 * Handles persistent logging of backup/restore events and dispatches Email / Telegram notifications.
 */
class Logger {
    /** @var int Max log file size before rotation (2 MB) */
    private const MAX_LOG_SIZE = 2097152;
    /** Bounded diagnostics even when external writes or failed rotation grow the file. */
    private const MAX_LOG_READ_BYTES = 262144;

    /**
     * Returns full path to the plugin log file.
     *
     * @return string
     */
    public static function get_log_file() {
        return RMS_BACKUP_UPLOAD_DIR . '/backup.log';
    }

    /**
     * Writes a log entry to the log file.
     *
     * @param string $message Log message.
     * @param string $level   Log level (INFO, WARNING, ERROR).
     */
    public static function log($message, $level = 'INFO') {
        // The log can name server paths: it is written only into protected storage.
        require_once __DIR__ . '/class-local-paths.php';
        try { Local_Paths::require_storage_guards(RMS_BACKUP_UPLOAD_DIR); }
        catch (\Throwable $error) { return false; }

        $file = self::get_log_file();
        clearstatcache(true, $file);
        if (is_link($file) || (file_exists($file) && !is_file($file))) { return false; }
        if (file_exists($file) && @filesize($file) > self::MAX_LOG_SIZE) {
            if (!@rename($file, $file . '.1')) { return false; } // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
        }

        $timestamp = gmdate('Y-m-d H:i:s');
        $level = strtoupper((string) $level);
        if (!in_array($level, ['INFO', 'WARNING', 'ERROR', 'DEBUG'], true)) { $level = 'INFO'; }
        $clean_msg = str_replace(["\r", "\n"], ' ', substr((string) $message, 0, 16384));
        $line = sprintf("[%s UTC] [%s] %s\n", $timestamp, strtoupper($level), $clean_msg);

        return @file_put_contents($file, $line, FILE_APPEND | LOCK_EX) === strlen($line);
    }

    public static function info($message) {
        self::log($message, 'INFO');
    }

    public static function warn($message) {
        self::log($message, 'WARNING');
    }

    public static function error($message) {
        self::log($message, 'ERROR');
    }

    /**
     * Reads the last N lines from the log file.
     *
     * @param int $max_lines Maximum number of lines to return.
     * @return string
     */
    public static function get_logs($max_lines = 250) {
        $max_lines = max(0, min(1000, (int) $max_lines));
        if ($max_lines === 0) { return ''; }
        $file = self::get_log_file();
        if (is_link($file) || !is_file($file) || !is_readable($file)) {
            return '';
        }

        clearstatcache(true, $file);
        $size = @filesize($file);
        if ($size === false) { return ''; }
        $offset = max(0, $size - self::MAX_LOG_READ_BYTES);
        // Include one preceding byte to distinguish a complete first line.
        $content = (string) @file_get_contents($file, false, null, max(0, $offset - 1), self::MAX_LOG_READ_BYTES + 1);
        if ($offset > 0) {
            if (isset($content[0]) && $content[0] === "\n") { $content = substr($content, 1); }
            else {
                $newline = strpos($content, "\n");
                $content = $newline === false ? '' : substr($content, $newline + 1);
            }
        }
        if ($content === '') {
            return '';
        }

        $lines = explode("\n", trim($content));
        if (count($lines) > $max_lines) {
            $lines = array_slice($lines, -$max_lines);
        }

        return implode("\n", $lines);
    }

    /**
     * Clears the plugin log file.
     *
     * @return bool
     */
    public static function clear() {
        $file = self::get_log_file();
        if (is_link($file) || (file_exists($file) && !is_file($file))) { return false; }
        if (file_exists($file)) {
            return @ file_put_contents($file, '') !== false;
        }
        return true;
    }

    /** Lite has no notification settings or remote delivery. */ public static function notify($success, $subject, $body) {}
}
