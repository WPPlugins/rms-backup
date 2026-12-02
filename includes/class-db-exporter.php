<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-local-paths.php';
require_once __DIR__ . '/class-sql-session.php';
require_once __DIR__ . '/class-database-scope.php';

/**
 * Class DB_Exporter
 * 
 * Handles exporting the WordPress database to a SQL file.
 * Implements chunked data retrieval to prevent memory exhaustion on large databases.
 */
class DB_Exporter {
    /** @var string Path to the output SQL file */
    private $output_file;
    
    /** @var int Number of rows to fetch per query */
    private $chunk_size;

    /** @var bool Restrict tables/views/routine/event names to the installation prefix. */
    private $only_wp_tables;

    /**
     * DB_Exporter constructor.
     * 
     * @param string $output_file Full path to the target SQL file.
     * @param int $chunk_size Number of rows to process in each chunk. Default 500.
     * @param bool $only_wp_tables Restrict table/view/routine/event names to the WordPress prefix.
     */
    public function __construct($output_file, $chunk_size = 500, $only_wp_tables = false) {
        $this->output_file = $output_file;
        $this->chunk_size = max(1, (int) $chunk_size);
        $this->only_wp_tables = (bool) $only_wp_tables;
    }

    /**
     * Escapes a MySQL identifier (table or column name) with backticks.
     *
     * @param string $identifier The table or column identifier.
     * @return string
     */
    private function quote_identifier($identifier) {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    /**
     * Executes the database export.
     * 
     * Iterates through all tables, fetches their structure, and
     * streams row data into the output file using chunking and batched INSERTs.
     * 
     * @return bool True on success, false on failure.
     */
    public function export() {
        if (is_link($this->output_file)) { return false; }
        $temporary = null; $handle = null; $owned = false; $success = false;
        try {
            $temporary = $this->output_file . '.partial-' . bin2hex(random_bytes(8));
            $handle = @fopen($temporary, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streams the SQL dump in chunks to a private temporary file published by atomic rename; WP_Filesystem has no stream/append API.
            $owned = is_resource($handle);
            if ($owned && Local_Paths::set_permissions($temporary, 0600) && $this->write_dump($handle) && fflush($handle)) {
                $closed = fclose($handle); $handle = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streams the SQL dump in chunks to a private temporary file published by atomic rename; WP_Filesystem has no stream/append API.
                if ($closed && !is_link($this->output_file)) {
                    $success = rename($temporary, $this->output_file); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
                    if ($success) { $owned = false; }
                }
            }
        } catch (\Throwable $e) {
            $success = false;
        } finally {
            try { if (is_resource($handle) && !fclose($handle)) { $success = false; } } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streams the SQL dump in chunks to a private temporary file published by atomic rename; WP_Filesystem has no stream/append API.
            catch (\Throwable $close_error) { $success = false; }
            try {
                if ($owned && (is_file($temporary) || is_link($temporary)) && !Local_Paths::delete_file($temporary)) { $success = false; }
            } catch (\Throwable $cleanup_error) { $success = false; }
        }
        return $success;
    }

    /** Authentication keys and salts that core may keep in the database are not exported. */
    private function exports_row(string $table, array $row): bool {
        global $wpdb;
        $base = (string) ($wpdb->base_prefix ?? $wpdb->prefix ?? '');
        if (preg_match('/^' . preg_quote($base, '/') . '(\d+_)?options$/D', $table)) { $name = $row['option_name'] ?? ''; }
        elseif ($table === $base . 'sitemeta') { $name = $row['meta_key'] ?? ''; }
        else { return true; }
        return preg_match('/^((auth|secure_auth|logged_in|nonce)_(key|salt)|secret_key)$/D', (string) $name) !== 1;
    }

    /** Streaming write with short-write/error detection, including a full disk. */
    private function write_all($handle, string $data): void {
        $offset = 0; $length = strlen($data);
        while ($offset < $length) {
            $written = fwrite($handle, substr($data, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streams the SQL dump in chunks to a private temporary file published by atomic rename; WP_Filesystem has no stream/append API.
            if (false === $written || 0 === $written) { throw new \RuntimeException('Database dump write failed.'); }
            $offset += $written;
        }
    }

    private function write_dump($handle): bool {
        global $wpdb;
        // SET TRANSACTION (without SESSION) refuses an already active transaction
        // instead of implicitly committing a caller's pending writes. It applies
        // only to the next transaction, not the connection's isolation default.
        if (false === $wpdb->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')) { return false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (false === $wpdb->query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY')) { return false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        $success = false;
        $session = SQL_Session::empty_state();
        try {
            SQL_Session::capture($wpdb, $session);
            $success = $this->write_snapshot_dump($handle);
        } finally {
            if (SQL_Session::restore($wpdb, $session) !== null) { $success = false; }
            // End only the read transaction started above, including read/I/O
            // failures. Never publish a dump if transaction release failed.
            if (false === $wpdb->query('ROLLBACK AND NO CHAIN NO RELEASE')) { $success = false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        }
        return $success;
    }

    /** InnoDB row consistency only; nontransactional tables/DDL need a quiet site. */
    private function write_snapshot_dump($handle): bool {
        global $wpdb;

        // Validate scope even when the database has no selected objects.
        if ($this->only_wp_tables) { Database_Scope::prefix($wpdb); }

        // Set session variables for consistent export
        if (false === $wpdb->query("SET NAMES 'utf8mb4'")) { return false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        // TIMESTAMP is rendered/interpreted in the connection timezone. Keep
        // absolute instants stable even when restoring on another server.
        if (false === $wpdb->query("SET SESSION time_zone='+00:00'")) { return false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        // SHOW CREATE and string escaping must use the same SQL grammar as
        // the dump reader, regardless of the caller's ANSI/backslash modes.
        if (false === $wpdb->query("SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO'")) { return false; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.

        $this->write_all($handle, "-- WP Backup Pro SQL Dump\n");
        $this->write_all($handle, "-- InnoDB snapshot; nontransactional tables and concurrent DDL are not covered.\n");
        $this->write_all($handle, "-- Generated: " . gmdate('Y-m-d H:i:s') . " UTC\n\n");
        $this->write_all($handle, "SET FOREIGN_KEY_CHECKS = 0;\n");
        $this->write_all($handle, "SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';\n");
        $this->write_all($handle, "SET TIME_ZONE = '+00:00';\n");
        $this->write_all($handle, "SET NAMES utf8mb4;\n\n");

        // Drop only backed-up events on the target before replacing their tables.
        // The source scheduler and source events are never altered by export.
        $events = $this->read_events();
        if ($events === null) { return false; }
        foreach ($events as $name => $metadata) {
            $this->write_all($handle, 'DROP EVENT IF EXISTS ' . $this->quote_identifier($name) . ";\n");
        }

        $full_tables = $wpdb->get_results('SHOW FULL TABLES', ARRAY_N); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (!is_array($full_tables) || !empty($wpdb->last_error)) {
            return false;
        }

        $base_tables = [];
        $views = [];

        foreach ($full_tables as $table_info) {
            $table_name = $table_info[0] ?? '';
            $table_type = strtoupper($table_info[1] ?? 'BASE TABLE');

            if ($table_name === '') {
                continue;
            }

            if ($this->only_wp_tables && strpos($table_name, Database_Scope::prefix($wpdb)) !== 0) {
                continue;
            }

            if ($table_type === 'VIEW') {
                $views[] = $table_name;
            } else {
                $base_tables[] = $table_name;
            }
        }

        // 1. Export Base Tables (structure + data)
        foreach ($base_tables as $table) {
            $quoted_table = $this->quote_identifier($table);

            $this->write_all($handle, "-- --------------------------------------------------------\n");
            // Database identifiers may contain newlines; never interpolate them
            // into a line comment where they could become executable SQL.
            $this->write_all($handle, "-- Table structure\n");
            $this->write_all($handle, "-- --------------------------------------------------------\n\n");
            $this->write_all($handle, "DROP TABLE IF EXISTS {$quoted_table};\n");

            $create_table = $wpdb->get_row($wpdb->prepare('SHOW CREATE TABLE %i', $table), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (empty($create_table['Create Table']) || !empty($wpdb->last_error)) { return false; }
            $this->write_all($handle, $create_table['Create Table'] . ";\n\n");

            // SELECT * omits invisible columns and includes generated values which
            // cannot be inserted. Export explicit writable columns in schema order.
            $metadata = $wpdb->get_results($wpdb->prepare('SHOW COLUMNS FROM %i', $table), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!is_array($metadata) || !$metadata || !empty($wpdb->last_error)) { return false; }
            $columns = [];
            foreach ($metadata as $column) {
                if (!is_array($column) || !isset($column['Field']) || !is_string($column['Field']) || $column['Field'] === ''
                    || (isset($column['Extra']) && !is_string($column['Extra']))) { return false; }
                if (preg_match('/\b(?:VIRTUAL|STORED|PERSISTENT)\s+GENERATED\b/i', $column['Extra'] ?? '')) { continue; }
                $columns[] = $column['Field'];
            }
            if (!$columns || count($columns) !== count(array_unique($columns))) { return false; }
            $column_sql = implode(', ', array_map([$this, 'quote_identifier'], $columns));

            // Data Export in Chunks
            $offset = 0;
            $insert_batch_limit = 100;

            while (true) {
                $rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
                    $wpdb->prepare('SELECT ' . implode(', ', array_fill(0, count($columns), '%i')) . ' FROM %i LIMIT %d OFFSET %d', ...array_merge($columns, [$table, $this->chunk_size, $offset])), // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- One %i placeholder is generated per validated column name, followed by the table, limit and offset values.
                    ARRAY_A
                );

                if (!is_array($rows) || !empty($wpdb->last_error)) { return false; }
                if (empty($rows)) {
                    break;
                }

                $batches = array_chunk($rows, $insert_batch_limit);
                foreach ($batches as $batch) {
                    $value_tuples = [];
                    foreach ($batch as $row) {
                        $fields = [];
                        if (!is_array($row)) { return false; }
                        if (!$this->exports_row($table, $row)) { continue; }
                        foreach ($columns as $column) {
                            if (!array_key_exists($column, $row)) { return false; }
                            $val = $row[$column];
                            if (is_null($val)) {
                                $fields[] = 'NULL';
                            } elseif (preg_match('/[^\x00-\x7f]/', (string) $val)) {
                                // ASCII SQL preserves arbitrary UTF-8/binary bytes without
                                // wpdb's approximate table-name parser corrupting metadata lookup.
                                // UNHEX returns a string (including for numeric-looking bytes).
                                $fields[] = "UNHEX('" . bin2hex((string) $val) . "')";
                            } else {
                                $escaped = esc_sql((string) $val);
                                // esc_sql protects % with a process-local marker. Dumps must contain literal SQL, not that marker.
                                if (method_exists($wpdb, 'remove_placeholder_escape')) { $escaped = $wpdb->remove_placeholder_escape($escaped); }
                                $fields[] = "'" . $escaped . "'";
                            }
                        }
                        $value_tuples[] = '(' . implode(',', $fields) . ')';
                    }

                    if (!empty($value_tuples)) {
                        $this->write_all(
                            $handle,
                            "INSERT INTO {$quoted_table} ({$column_sql}) VALUES\n" . implode(",\n", $value_tuples) . ";\n"
                        );
                    }
                }

                $count_rows = count($rows);
                $offset += $this->chunk_size;
                unset($rows, $batches);

                if ($count_rows < $this->chunk_size) {
                    break;
                }
            }
            $this->write_all($handle, "\n");
        }

        // Functions must exist before views that call them; routine bodies are
        // defined, never executed, while restoring their tables and dependents.
        if (!$this->write_routines($handle)) { return false; }

        // 2. Stand-ins make dependent views restorable regardless of the server's
        // listing order. These statements only go into the dump, never the source.
        foreach ($views as $view) {
            $metadata = $wpdb->get_results($wpdb->prepare('SHOW FULL COLUMNS FROM %i', $view), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!is_array($metadata) || !$metadata || !empty($wpdb->last_error)) { return false; }
            $definitions = []; $seen = [];
            foreach ($metadata as $column) {
                if (!is_array($column) || !isset($column['Field'], $column['Type']) || !is_string($column['Field']) || $column['Field'] === ''
                    || !is_string($column['Type']) || trim($column['Type']) === '' || isset($seen[$column['Field']])) { return false; }
                $seen[$column['Field']] = true;
                // Type is SQL type metadata supplied by SHOW, not request input.
                $definition = $this->quote_identifier($column['Field']) . ' ' . $column['Type'];
                if (isset($column['Collation'])) {
                    if (!is_string($column['Collation']) || !preg_match('/^[a-z0-9_]+$/iD', $column['Collation'])) { return false; }
                    $definition .= ' COLLATE ' . $this->quote_identifier($column['Collation']);
                }
                $definitions[] = $definition;
            }
            $quoted_view = $this->quote_identifier($view);
            $this->write_all($handle, "-- Stand-in for view\nDROP TABLE IF EXISTS {$quoted_view};\nDROP VIEW IF EXISTS {$quoted_view};\n");
            $this->write_all($handle, "CREATE TABLE {$quoted_view} (\n" . implode(",\n", $definitions) . "\n) ENGINE=MyISAM;\n\n");
        }

        // 3. Replace every stand-in with its actual view definition.
        foreach ($views as $view) {
            $quoted_view = $this->quote_identifier($view);

            $this->write_all($handle, "-- --------------------------------------------------------\n");
            $this->write_all($handle, "-- View structure\n");
            $this->write_all($handle, "-- --------------------------------------------------------\n\n");
            $this->write_all($handle, "DROP TABLE IF EXISTS {$quoted_view};\nDROP VIEW IF EXISTS {$quoted_view};\n");

            $create_view = $wpdb->get_row($wpdb->prepare('SHOW CREATE VIEW %i', $view), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (empty($create_view['Create View']) || !empty($wpdb->last_error)) { return false; }
            $this->write_all($handle, $create_view['Create View'] . ";\n\n");
        }

        // Recreate triggers only after loading rows, never while replaying data.
        if ($base_tables && !$this->write_triggers($handle, $base_tables)) { return false; }
        foreach ($events as $name => $metadata) {
            $this->write_all($handle, '-- Event source status: ' . $metadata['source_status'] . "; restored DISABLED, enable explicitly after verification.\n");
            if (!$this->write_program($handle, 'EVENT', $name, $metadata, 'Create Event')) { return false; }
        }
        $this->write_all($handle, "SET FOREIGN_KEY_CHECKS = 1;\n-- Dump completed\n");
        return true;
    }

    private function write_triggers($handle, array $tables): bool {
        global $wpdb;
        $triggers = $wpdb->get_results('SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() ORDER BY EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, ACTION_ORDER', ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (!is_array($triggers) || !empty($wpdb->last_error)) { return false; }
        $included = array_fill_keys($tables, true); $seen = [];
        foreach ($triggers as $trigger) {
            if (!is_array($trigger) || !isset($trigger['TRIGGER_NAME'], $trigger['EVENT_OBJECT_TABLE']) || !is_string($trigger['TRIGGER_NAME'])
                || $trigger['TRIGGER_NAME'] === '' || !is_string($trigger['EVENT_OBJECT_TABLE'])) { return false; }
            if (!isset($included[$trigger['EVENT_OBJECT_TABLE']])) { continue; }
            $name = $trigger['TRIGGER_NAME'];
            if (isset($seen[$name])) { return false; }
            $seen[$name] = true;
            $metadata = $wpdb->get_row($wpdb->prepare('SHOW CREATE TRIGGER %i', $name), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!$this->write_program($handle, 'TRIGGER', $name, $metadata, 'SQL Original Statement')) { return false; }
        }
        return true;
    }

    private function write_routines($handle): bool {
        global $wpdb;
        $routines = $wpdb->get_results('SELECT ROUTINE_NAME, ROUTINE_TYPE FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE() ORDER BY ROUTINE_TYPE, ROUTINE_NAME', ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (!is_array($routines) || !empty($wpdb->last_error)) { return false; }
        $seen = [];
        foreach ($routines as $routine) {
            if (!is_array($routine) || !isset($routine['ROUTINE_NAME'], $routine['ROUTINE_TYPE']) || !is_string($routine['ROUTINE_NAME'])
                || $routine['ROUTINE_NAME'] === '' || !in_array($routine['ROUTINE_TYPE'], ['FUNCTION','PROCEDURE'], true)) { return false; }
            $name = $routine['ROUTINE_NAME']; $type = $routine['ROUTINE_TYPE'];
            if ($this->only_wp_tables && strpos($name, Database_Scope::prefix($wpdb)) !== 0) { continue; }
            $key = $type . ':' . $name;
            if (isset($seen[$key])) { return false; }
            $seen[$key] = true;
            // Keep each SQL grammar fixed; only the identifier is substituted.
            $metadata = $type === 'FUNCTION'
                ? $wpdb->get_row($wpdb->prepare('SHOW CREATE FUNCTION %i', $name), ARRAY_A) // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
                : $wpdb->get_row($wpdb->prepare('SHOW CREATE PROCEDURE %i', $name), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!$this->write_program($handle, $type, $name, $metadata, 'Create ' . ucfirst(strtolower($type)))) { return false; }
        }
        return true;
    }

    /** Selected event metadata; NULL means no complete dump can be published. */
    private function read_events(): ?array {
        global $wpdb;
        $rows = $wpdb->get_results('SELECT EVENT_NAME, STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE() ORDER BY EVENT_NAME', ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (!is_array($rows) || !empty($wpdb->last_error)) { return null; }
        $events = [];
        foreach ($rows as $row) {
            if (!is_array($row) || !isset($row['EVENT_NAME'], $row['STATUS']) || !is_string($row['EVENT_NAME']) || $row['EVENT_NAME'] === ''
                || !in_array($row['STATUS'], ['ENABLED', 'DISABLED', 'SLAVESIDE_DISABLED', 'REPLICA_SIDE_DISABLED'], true)) { return null; }
            $name = $row['EVENT_NAME'];
            if ($this->only_wp_tables && strpos($name, Database_Scope::prefix($wpdb)) !== 0) { continue; }
            if (isset($events[$name])) { return null; }
            $metadata = $wpdb->get_row($wpdb->prepare('SHOW CREATE EVENT %i', $name), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!is_array($metadata) || !empty($wpdb->last_error) || !isset($metadata['Create Event'], $metadata['sql_mode'], $metadata['time_zone'])
                || !is_string($metadata['Create Event']) || !is_string($metadata['sql_mode'])
                || !is_string($metadata['time_zone']) || !preg_match('/^[a-z0-9_+\/:\-]+$/iD', $metadata['time_zone'])) { return null; }
            $definition = $this->disabled_event_definition($metadata['Create Event'], $metadata['sql_mode']);
            if ($definition === null) { return null; }
            $metadata['Create Event'] = $definition;
            $metadata['source_status'] = $row['STATUS'];
            $events[$name] = $metadata;
        }
        return $events;
    }

    /** Rewrite only SHOW CREATE EVENT's header status, never its SQL body. */
    private function disabled_event_definition(string $sql, string $mode): ?string {
        $words = []; $length = strlen($sql); $body = false;
        $backslash = !in_array('NO_BACKSLASH_ESCAPES', explode(',', strtoupper($mode)), true);
        $ansi = in_array('ANSI_QUOTES', explode(',', strtoupper($mode)), true);
        for ($i = 0; $i < $length;) {
            $char = $sql[$i];
            if ($char === "'" || $char === '"' || $char === '`') {
                $quote = $char; ++$i; $closed = false;
                $string = $quote === "'" || ($quote === '"' && !$ansi);
                while ($i < $length) {
                    if ($string && $backslash && $sql[$i] === '\\') { $i += 2; continue; }
                    if ($sql[$i++] !== $quote) { continue; }
                    if ($i < $length && $sql[$i] === $quote) { ++$i; continue; }
                    $closed = true; break;
                }
                if (!$closed) { return null; }
                continue;
            }
            if (substr($sql, $i, 2) === '/*') {
                $end = strpos($sql, '*/', $i + 2);
                // Executable comments are not expected in a SHOW CREATE header.
                if ($end === false || substr($sql, $i, 3) === '/*!') { return null; }
                $i = $end + 2; continue;
            }
            if ($char === '#' || (substr($sql, $i, 2) === '--' && ($i + 2 >= $length || ord($sql[$i + 2]) <= 32))) {
                $end = strpos($sql, "\n", $i); $i = $end === false ? $length : $end + 1; continue;
            }
            if (preg_match('/[a-z_]/i', $char)) {
                $start = $i++;
                while ($i < $length && preg_match('/[a-z0-9_$]/i', $sql[$i])) { ++$i; }
                $word = strtoupper(substr($sql, $start, $i - $start));
                if ($word === 'DO') { $body = true; break; }
                $words[] = [$word, $start, $i];
            } else { ++$i; }
        }
        if (!$body || ($words[0][0] ?? '') !== 'CREATE') { return null; }
        for ($i = 0, $count = count($words); $i < $count - 3; ++$i) {
            if ($words[$i][0] !== 'ON' || $words[$i + 1][0] !== 'COMPLETION') { continue; }
            $status = $i + 2;
            if ($words[$status][0] === 'NOT') { ++$status; }
            if (($words[$status++][0] ?? '') !== 'PRESERVE' || !in_array($words[$status][0] ?? '', ['ENABLE', 'DISABLE'], true)) { return null; }
            $end = $words[$status][2];
            if (($words[$status + 1][0] ?? '') === 'ON') {
                if (!in_array($words[$status + 2][0] ?? '', ['SLAVE', 'REPLICA'], true)) { return null; }
                $end = $words[$status + 2][2];
            }
            return substr($sql, 0, $words[$status][1]) . 'DISABLE' . substr($sql, $end);
        }
        return null;
    }

    /** Shared framing/context for server-supplied trigger/routine/event definitions. */
    private function write_program($handle, string $type, string $name, $metadata, string $key): bool {
        global $wpdb;
        if (!is_array($metadata) || !empty($wpdb->last_error) || !isset($metadata[$key], $metadata['sql_mode'], $metadata['collation_connection'])
            || !is_string($metadata[$key]) || trim($metadata[$key]) === ''
            || !is_string($metadata['sql_mode']) || !preg_match('/^[a-z0-9_,]*$/iD', $metadata['sql_mode'])
            || !is_string($metadata['collation_connection']) || !preg_match('/^[a-z0-9_]+$/iD', $metadata['collation_connection'])) { return false; }
        $definition = $metadata[$key];
        $delimiter = '$RMS_' . $type . '_' . substr(hash('sha256', $definition), 0, 16) . '$';
        if (strpos($definition, $delimiter) !== false) { return false; }
        $quoted = $this->quote_identifier($name);
        if ($type === 'EVENT') {
            if (!isset($metadata['time_zone']) || !is_string($metadata['time_zone']) || !preg_match('/^[a-z0-9_+\/:\-]+$/iD', $metadata['time_zone'])) { return false; }
            $this->write_all($handle, "SET TIME_ZONE = '" . $metadata['time_zone'] . "';\n");
        }
        $this->write_all($handle, "DROP {$type} IF EXISTS {$quoted};\nSET SQL_MODE = '" . $metadata['sql_mode'] . "';\nSET collation_connection = '" . $metadata['collation_connection'] . "';\n");
        $this->write_all($handle, "DELIMITER {$delimiter}\n{$definition}\n{$delimiter}\nDELIMITER ;\n");
        $this->write_all($handle, "SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';\nSET NAMES utf8mb4;\n\n");
        if ($type === 'EVENT') { $this->write_all($handle, "SET TIME_ZONE = '+00:00';\n"); }
        return true;
    }
}
