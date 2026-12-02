<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Kernel lease inodes are runtime state, never backup/restore/delete payloads. */
final class Runtime_Locks {
    public static function contains($path): bool {
        return in_array(strtolower(basename(str_replace('\\', '/', (string) $path))), [
            '.maintenance.lock', '.rms-sqlite-restore.lock', 'sqlite-restore.lock',
        ], true);
    }
}
