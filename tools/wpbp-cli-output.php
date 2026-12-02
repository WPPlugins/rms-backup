<?php
/** Plain terminal output, never HTML; do not pass secrets to this helper. */
if (!defined('ABSPATH')) { exit; }
function rms_backup_lite_cli_text(string $message): string {
    $safe = preg_replace_callback('/[\p{Cc}\p{Cf}]/u', static function ($match) {
        return in_array($match[0], ["\n", "\t"], true) ? $match[0] : '?';
    }, $message);
    if ($safe === null) {
        // Invalid filename bytes: represent them visibly rather than emit controls.
        $safe = preg_replace_callback('/[^\x20-\x7e\n\t]/', static fn($match) => '\\x' . bin2hex($match[0]), $message);
    }
    return $safe;
}
function rms_backup_lite_cli_output(string $message, bool $error = false): void {
    fwrite($error ? STDERR : STDOUT, rms_backup_lite_cli_text($message)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Writes plain text to the WP-CLI terminal (STDOUT/STDERR); this is not a file operation.
}
