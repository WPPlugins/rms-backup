<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Request-local SQL connection settings, shared by export and import. */
final class SQL_Session {
    private const FIELDS = ['sql_mode', 'character_set_client', 'character_set_connection', 'character_set_results', 'collation_connection', 'foreign_key_checks', 'time_zone'];

    public static function empty_state(): array { return ['prefix' => null, 'saved' => false]; }

    /** Save native NULL/numeric/string values without PHP byte conversions. */
    public static function capture($database, array &$session): void {
        $session['prefix'] = 'rms_wpbp_' . bin2hex(random_bytes(8));
        $capture = array_map(static fn($field) => '@' . $session['prefix'] . '_' . $field . ' = @@SESSION.' . $field, self::FIELDS);
        if (false === $database->query('SET ' . implode(', ', $capture))) {
            throw new \RuntimeException('Cannot capture database session before operation.');
        }
        $session['saved'] = true;
    }

    /** Attempt every reset, then clear saved values; caller owns error precedence. */
    public static function restore($database, array $session): ?\Throwable {
        $error = null;
        if ($session['saved']) {
            foreach (self::FIELDS as $field) {
                try {
                    // Both identifiers come from this fixed list/random hex,
                    // never from request input or the imported SQL file.
                    if ($database->query('SET SESSION ' . $field . ' = @' . $session['prefix'] . '_' . $field) === false) {
                        throw new \RuntimeException('Cannot restore database session.');
                    }
                } catch (\Throwable $failure) { $error = $error ?? $failure; }
            }
        }
        if ($session['prefix'] !== null) {
            try {
                $clear = array_map(static fn($field) => '@' . $session['prefix'] . '_' . $field . ' = NULL', self::FIELDS);
                if ($database->query('SET ' . implode(', ', $clear)) === false) { throw new \RuntimeException('Cannot clear saved database session values.'); }
            } catch (\Throwable $failure) { $error = $error ?? $failure; }
        }
        return $error;
    }
}
