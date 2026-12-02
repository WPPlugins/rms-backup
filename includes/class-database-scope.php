<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Database object scope for full-installation backup and URL migration. */
final class Database_Scope {
    public static function prefix($database): string {
        $network = function_exists('is_multisite') && is_multisite();
        $prefix = $network ? ($database->base_prefix ?? null) : ($database->prefix ?? null);
        if (!is_string($prefix) || $prefix === '') {
            throw new \RuntimeException('Cannot determine database table scope for backup or URL migration.');
        }
        return $prefix;
    }
}
