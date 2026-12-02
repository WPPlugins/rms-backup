<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Request validation shared by editions. No filesystem mutation. */
final class Admin_Input {
    /** Paths are opaque filesystem bytes, not HTML; validate instead of stripping tags. */
    public static function local_path($value): string {
        if (!is_string($value) || strlen($value) > 8192) {
            throw new \InvalidArgumentException(__('Invalid local import path.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        $path = wp_unslash($value);
        if (strlen($path) > 4096 || strpos($path, "\0") !== false) { throw new \InvalidArgumentException(__('Invalid local import path.', 'rms-backup')); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        $path = trim($path);
        if ($path === '') { throw new \InvalidArgumentException(__('A local import path is required.', 'rms-backup')); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        return $path;
    }

    public static function passphrase($value): ?string {
        if (null === $value) { return null; }
        if (!is_string($value) || strlen($value) > 65536) {
            throw new \InvalidArgumentException(__('Invalid passphrase value.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        // Password bytes must not be trimmed, HTML-stripped or text-sanitized.
        return wp_unslash($value);
    }

    /** Validate the whole batch before the importer may move/delete anything. */
    public static function uploaded_files($upload): array {
        if (!is_array($upload) || !isset($upload['tmp_name'], $upload['name'], $upload['error'])) {
            throw new \InvalidArgumentException(__('No valid backup upload was provided.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        $multiple = is_array($upload['tmp_name']);
        $paths = $multiple ? $upload['tmp_name'] : [$upload['tmp_name']];
        $names = $multiple ? $upload['name'] : [$upload['name']];
        $errors = $multiple ? $upload['error'] : [$upload['error']];
        if (!is_array($names) || !is_array($errors) || !$paths || count($paths) > 100 || array_keys($paths) !== array_keys($names) || array_keys($paths) !== array_keys($errors)) {
            throw new \InvalidArgumentException(__('Malformed backup upload batch.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        $items = [];
        foreach ($paths as $key => $path) {
            if (!is_string($path) || !is_string($names[$key]) || !is_int($errors[$key]) || UPLOAD_ERR_OK !== $errors[$key] || !is_uploaded_file($path) || is_link($path)) {
                throw new \InvalidArgumentException(__('A backup part was not uploaded successfully.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
            $name = sanitize_file_name(wp_unslash($names[$key]));
            $extension = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            clearstatcache(true, $path);
            $bytes = filesize($path);
            if (!in_array($extension, ['zip', 'json'], true) || false === $bytes || $bytes < 1 || $bytes > wp_max_upload_size() || ('json' === $extension && $bytes > 2097152)) {
                throw new \InvalidArgumentException(__('Invalid backup part type or size.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
            $items[] = ['tmp_name' => $path, 'name' => $name];
        }
        return $items;
    }
}
