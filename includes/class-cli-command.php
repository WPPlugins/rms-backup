<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }
require_once dirname(__DIR__) . '/tools/wpbp-cli-output.php';
class CLI_Command {
/** Plain terminal context, shared by all command messages. */
    private static function console_message(string $method, $message): void {
        if (!in_array($method, ['log', 'success', 'warning', 'error'], true)) { throw new \LogicException('Invalid console output method.'); }
        \WP_CLI::$method(\rms_backup_lite_cli_text((string) $message));
    }
/** Tables are also a terminal sink, including plugin-supplied SQLite paths. */
    private static function console_table(array $items, array $fields): void {
        foreach ($items as &$row) {
            foreach ($fields as $field) {
                if (isset($row[$field]) && is_string($row[$field])) {
                    $row[$field] = str_replace(["\n", "\t"], ' ', \rms_backup_lite_cli_text($row[$field]));
                }
            }
        }
        unset($row);
        \WP_CLI\Utils\format_items('table', $items, $fields);
    }
/**
     * Show legacy migration status or queue a background retry. Does not copy files.
     *
     * ## OPTIONS
     *
     * [--retry]
     * : Queue a retry after resolving conflicts. Run due WP-Cron events separately.
     */
    public function legacy($args, $assoc_args) {
        $state = isset($assoc_args['retry']) ? Legacy_Migration::enqueue() : Legacy_Migration::status();
        self::console_message('log', 'Legacy migration: ' . ($state['status'] ?? 'not queued'));
        foreach ((array) ($state['errors'] ?? []) as $message) { self::console_message('warning', $message); }
    }
/**
     * Runs a backup immediately (supports full, selective, and incremental modes).
     *
     * ## OPTIONS
     *
     * [--scope=<scope>]
     * : Backup scope profile: full, incremental, only-db, only-sqlite, db-sqlite, only-files, only-files-incremental.
     *
     * [--only-db]
     * : Backup only the MySQL database.
     *
     * [--only-sqlite]
     * : Backup only registered/discovered SQLite databases via online hot snapshots.
     *
     * [--db-sqlite]
     * : Backup both MySQL and SQLite databases without WordPress files.
     *
     * [--only-files]
     * : Backup only WordPress files (excluding MySQL and SQLite).
     *
     * [--incremental]
     * : Backup only files added or modified since the last baseline backup (plus DB/SQLite unless --only-files is set).
     *
     * [--since=<timestamp>]
     * : Optional Unix timestamp or date string (e.g. "2026-10-17 00:00:00") for incremental file comparison.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup run
     *     wp rms-backup run --only-db
     *     wp rms-backup run --only-sqlite
     *     wp rms-backup run --db-sqlite
     *     wp rms-backup run --incremental
     *     wp rms-backup run --only-files --incremental
     *
     * @when after_wp_load
     */
    public function run($args, $assoc_args) {
        $overrides = [];

        if (!empty($assoc_args['scope'])) {
            $overrides = Backup_Engine::resolve_scope_overrides($assoc_args['scope']);
        } elseif (!empty($assoc_args['only-db'])) {
            $overrides = Backup_Engine::resolve_scope_overrides('only-db');
        } elseif (!empty($assoc_args['only-sqlite'])) {
            $overrides = Backup_Engine::resolve_scope_overrides('only-sqlite');
        } elseif (!empty($assoc_args['db-sqlite'])) {
            $overrides = Backup_Engine::resolve_scope_overrides('db-sqlite');
        } elseif (!empty($assoc_args['only-files'])) {
            $overrides = Backup_Engine::resolve_scope_overrides(!empty($assoc_args['incremental']) ? 'only-files-incremental' : 'only-files');
        } elseif (!empty($assoc_args['incremental'])) {
            $overrides = Backup_Engine::resolve_scope_overrides('incremental');
        }

        if (!empty($assoc_args['incremental'])) {
            $overrides['incremental_files'] = true;
            $overrides['backup_files'] = true;
        }

        if (!empty($assoc_args['since'])) {
            $raw_since = $assoc_args['since'];
            $ts = is_numeric($raw_since) ? (int) $raw_since : (int) strtotime((string) $raw_since);
            if ($ts > 0) {
                $overrides['incremental_since'] = $ts;
                $overrides['incremental_files'] = true;
            }
        }

        if (!empty($assoc_args['accept-storage-risk'])) {
            $overrides['accept_storage_risk'] = true;
        }

        if (isset($assoc_args['encrypt']) || !empty($assoc_args['passphrase'])) {
            $overrides['encryption_enabled'] = true;
        }

        if (!empty($assoc_args['passphrase'])) {
            $overrides['passphrase'] = (string) $assoc_args['passphrase'];
        }

        self::console_message('log', 'Starting backup...');
        try {
            $engine = new Backup_Engine(null, $overrides);
            $res = $engine->start_backup();
            $extra = !empty($res['incremental'])
                ? sprintf(' (Incremental: %d changed, %d deleted)', $res['changed_files_count'] ?? 0, $res['deleted_files_count'] ?? 0)
                : '';
            if (!empty($res['partial'])) { $extra .= sprintf(' (INCOMPLETE: %d SQLite stores skipped; older backups retained)', count($res['sqlite_skipped'] ?? [])); }
            self::console_message(!empty($res['partial']) ? 'warning' : 'success', sprintf(
                'Backup %s completed! Parts created: %d, SQLite stores: %d%s',
                $res['id'],
                count($res['parts'] ?? []),
                count($res['sqlite_stores'] ?? []),
                $extra
            ));
        } catch (\Throwable $e) {
            self::console_message('error', $e->getMessage());
        }
    }
/**
     * Lists existing local backups.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup list
     *
     * @subcommand list
     * @when after_wp_load
     */
    public function list_backups($args, $assoc_args) {
        $items = [];
        if (file_exists(RMS_BACKUP_UPLOAD_DIR)) {
            $dirs = array_filter(glob(RMS_BACKUP_UPLOAD_DIR . '/*') ?: [], 'is_dir');
            foreach ($dirs as $dir) {
                if (is_link($dir)) { continue; }
                $id = basename($dir);
                if (!preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/', $id)) {
                    continue;
                }
                $parts = Restore_Engine::get_backup_parts($dir);
                $size = 0;
                foreach ($parts as $p) {
                    $size += (int) @filesize($p);
                }
                $sqlite_count = 0;
                $type = 'Full';
                if (file_exists($dir . '/manifest.json')) {
                    $m = Local_Paths::read_json($dir . '/manifest.json') ?? [];
                    if (!empty($m['size_bytes']) && $size === 0) {
                        $size = (int) $m['size_bytes'];
                    }
                    if (!empty($m['type']) && is_string($m['type'])) {
                        $type = (string) $m['type'];
                    }
                    $sqlite_count = is_array($m['sqlite_stores'] ?? null) ? count($m['sqlite_stores']) : 0;
                }
                $items[] = [
                    'ID' => $id,
                    'Date' => gmdate('Y-m-d H:i:s', (int) @filemtime($dir)),
                    'Type' => $type,
                    'Parts' => count($parts),
                    'SQLite' => $sqlite_count,
                    'Size' => size_format($size),
                ];
            }
        }

        if (empty($items)) {
            self::console_message('log', 'No local backups found. Import local archive parts with `wp rms-backup import`.');
            return;
        }

        self::console_table($items, ['ID', 'Date', 'Type', 'Parts', 'SQLite', 'Size']);
    }
/**
     * Imports a external backup `.zip` file or directory of parts from the local server filesystem.
     *
     * ## OPTIONS
     *
     * <path>
     * : Path to a `.zip` file or directory containing `backup_part*.zip` on the server disk.
     *
     * [--restore]
     * : Immediately restore the imported backup after registration.
     *
     * [--auto-migrate-url]
     * : When used with --restore, automatically replace the source site URL with the current site URL.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup import /tmp/wp-backup.zip
     *     wp rms-backup import /tmp/my-backup-folder --restore --auto-migrate-url
     *
     * @when after_wp_load
     */
    public function import($args, $assoc_args) {
        $source_path = $args[0] ?? '';
        if ($source_path === '') {
            self::console_message('error', 'Please specify a local file or directory path to import.');
            return;
        }

        self::console_message('log', "Importing backup from {$source_path}...");
        try {
            $res = Restore_Engine::import_local_path($source_path);
            self::console_message('success', sprintf(
                'Imported backup as %s (Type: %s, Parts: %d, Size: %s).',
                $res['id'],
                $res['manifest']['type'] ?? 'Full',
                count($res['manifest']['parts'] ?? []),
                size_format((int) ($res['manifest']['size_bytes'] ?? 0))
            ));

            if (!empty($assoc_args['restore'])) {
                $this->restore([$res['id']], $assoc_args);
            }
        } catch (\Throwable $e) {
            self::console_message('error', $e->getMessage());
        }
    }
/**
     * Lists all discovered and registered SQLite stores on the current site.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup sqlite
     *
     * @when after_wp_load
     */
    public function sqlite($args, $assoc_args) {
        $manager = new SQLite_Manager();
        $stores = $manager->discover_stores();

        if (empty($stores)) {
            self::console_message('log', 'No active SQLite stores discovered on this site.');
            return;
        }

        $items = [];
        foreach ($stores as $id => $store) {
            $path = $store['path'];
            $size = is_file($path) ? (int) @filesize($path) : 0;
            $items[] = [
                'Store ID' => $id,
                'Plugin' => $store['plugin_slug'],
                'Role' => $store['role'],
                'Size' => size_format($size),
                'Path' => $path,
            ];
        }

        self::console_table($items, ['Store ID', 'Plugin', 'Role', 'Size', 'Path']);
    }
/**
     * Restores a local backup by ID, with selective restore and serialized-safe Search & Replace.
     * Database events in newly generated backups are restored disabled. Enable
     * them explicitly after verifying the site; the global scheduler is unchanged.
     * Each call applies only the selected archive, without automatic chain replay.
     * For incremental files, restore the base and intervening increments first;
     * the destination baseline is not verified.
     *
     * ## OPTIONS
     *
     * <id>
     * : The backup ID to restore.
     *
     * [--only-db]
     * : Restore only the MySQL database from the backup archive.
     *
     * [--only-sqlite]
     * : Restore only the SQLite databases from the backup archive.
     *
     * [--only-files]
     * : Restore only the WordPress files from the backup archive.
     *
     * [--apply-deletions]
     * : When restoring an incremental backup, delete files that were removed since the baseline backup.
     *
     * [--search=<old>]
     * : Optional old URL/string to search for in database tables.
     *
     * [--replace=<new>]
     * : Optional new URL/string to replace with in database tables.
     *
     * [--auto-migrate-url]
     * : Automatically replace the backup's original site_url with the current site_url().
     *
     * ## EXAMPLES
     *
     *     wp rms-backup restore 2026-10-17_12-00-00_a1b2c3d4 --auto-migrate-url
     *     wp rms-backup restore 2026-10-17_12-00-00_a1b2c3d4 --pull --auto-migrate-url
     *     wp rms-backup restore 2026-10-17_12-00-00_a1b2c3d4 --only-sqlite
     *     wp rms-backup restore 2026-10-17_12-00-00_a1b2c3d4 --search=https://old.example.com --replace=https://new.example.com
     *
     * @when after_wp_load
     */
    public function restore($args, $assoc_args) {
        $id = $args[0] ?? '';
        if ($id === '') {
            self::console_message('error', 'Please specify a backup <id> to restore.');
            return;
        }

        $local_dir = RMS_BACKUP_UPLOAD_DIR . '/' . sanitize_text_field($id);
        if ((!is_dir($local_dir) || !empty($assoc_args['pull'])) && !is_dir($local_dir)) {
            self::console_message('log', "Backup {$id} not found locally; pulling from remote storage...");
            try {
                $storage = new Storage_Manager();
                $storage->pull_backup($id);
            } catch (\Throwable $e) {
                self::console_message('error', $e->getMessage());
                return;
            }
        }

        $restore_db = true;
        $restore_sqlite = true;
        $restore_files = true;

        if (!empty($assoc_args['only-db']) || !empty($assoc_args['only-sqlite']) || !empty($assoc_args['only-files'])) {
            $restore_db = !empty($assoc_args['only-db']);
            $restore_sqlite = !empty($assoc_args['only-sqlite']);
            $restore_files = !empty($assoc_args['only-files']);
        }

        self::console_message('log', "Restoring selected backup {$id}; automatic chain replay is not performed...");
        try {
            $restore = new Restore_Engine($id);
            $res = $restore->restore([
                'search' => $assoc_args['search'] ?? '',
                'replace' => $assoc_args['replace'] ?? '',
                'auto_migrate_url' => !empty($assoc_args['auto-migrate-url']),
                'restore_db' => $restore_db,
                'restore_sqlite' => $restore_sqlite,
                'restore_files' => $restore_files,
                'apply_deletions' => !empty($assoc_args['apply-deletions']),
                'passphrase' => $assoc_args['passphrase'] ?? '',
            ]);
            self::console_message('success', sprintf(
                'Selected backup %s applied. Files: %d (deleted: %d), SQL queries: %d, SQLite stores: %d, Migrated rows: %d',
                $id,
                $res['files_restored'],
                $res['files_deleted'] ?? 0,
                $res['queries_executed'],
                $res['sqlite_restored'] ?? 0,
                $res['replaced_rows'] ?? 0
            ));
        } catch (\Throwable $e) {
            self::console_message('error', $e->getMessage());
        }
    }
/**
     * Deletes a local backup by ID.
     *
     * ## OPTIONS
     *
     * <id>
     * : The backup ID to delete.
     *
     * @when after_wp_load
     */
    public function delete($args, $assoc_args) {
        $id = $args[0] ?? '';
        try {
            Backup_Engine::delete_backup($id);
            self::console_message('success', "Backup {$id} deleted.");
        } catch (\Throwable $e) {
            self::console_message('error', $e->getMessage());
        }
    }
/**
     * Displays recent backup log entries.
     *
     * @when after_wp_load
     */
    public function logs($args, $assoc_args) {
        $logs = Logger::get_logs(100);
        self::console_message('log', $logs !== '' ? $logs : 'Log is empty.');
    }
/**
     * Verifies the integrity of a backup archive (ZIP structure, manifest checksums, SQL dump, and SQLite databases).
     *
     * ## OPTIONS
     *
     * <backup-id>
     * : The ID of the backup directory to verify.
     *
     * [--deep]
     * : Stream entry sizes/CRC, inspect SQL headers and execute SQLite PRAGMA quick_check. Default: true.
     *
     * [--json]
     * : Output verification diagnostics as JSON.
     *
     * [--format=<format>]
     * : Output format. WP-CLI normalizes --json to --format=json.
     * ---
     * default: text
     * options:
     *   - text
     *   - json
     * ---
     *
     * [--passphrase=<passphrase>]
     * : Archive passphrase. Prefer the configuration constant to avoid shell history.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup verify 2026-10-18_10-00-00
     *     wp rms-backup verify 2026-10-18_10-00-00 --json
     *
     * @when after_wp_load
     */
    public function verify($args, $assoc_args) {
        $backup_id = $args[0] ?? '';
        if ('' === $backup_id) {
            self::console_message('error', 'Please provide a backup ID to verify.');
        }

        $deep = !isset($assoc_args['deep']) || (bool) $assoc_args['deep'];
        $passphrase = $assoc_args['passphrase'] ?? '';
        $result = Restore_Engine::verify_backup($backup_id, $deep, ['passphrase' => $passphrase]);

        if (!empty($assoc_args['json']) || ($assoc_args['format'] ?? 'text') === 'json') {
            self::console_message('log', wp_json_encode($result));
            if (($result['status'] ?? '') !== 'valid') { \WP_CLI::halt(1); }
            return;
        }

        self::console_message('log', sprintf('Verifying backup %s (%d parts on disk)...', $backup_id, $result['parts_count']));

        foreach ($result['checks'] as $check_key => $check) {
            $prefix = strtoupper($check['status']);
            $msg = sprintf('[%s] %s: %s', $prefix, $check_key, $check['message']);
            if ($check['status'] === 'pass') {
                self::console_message('log', \WP_CLI::colorize("%G{$msg}%n"));
            } elseif ($check['status'] === 'fail') {
                self::console_message('log', \WP_CLI::colorize("%R{$msg}%n"));
            } else {
                self::console_message('log', \WP_CLI::colorize("%Y{$msg}%n"));
            }
        }

        if (!empty($result['warnings'])) {
            foreach ($result['warnings'] as $w) {
                self::console_message('warning', $w);
            }
        }

        if ($result['status'] === 'valid') {
            self::console_message('success', sprintf('Backup %s passed all integrity checks and is valid for restore.', $backup_id));
        } else {
            foreach ($result['errors'] as $e) {
                self::console_message('log', \WP_CLI::colorize("%RERROR: {$e}%n"));
            }
            self::console_message('error', sprintf('Backup %s verification failed with status: %s.', $backup_id, $result['status']));
        }
    }
/**
     * Inspects active restore state, triggers emergency rollback, or lifts maintenance locks.
     *
     * ## OPTIONS
     *
     * [--rollback]
     * : Roll back database, SQLite stores, and files to the pre-restore Safety Snapshot.
     *
     * [--maintenance-off]
     * : End maintenance mode and remove the unfinished-restore marker.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup restore-recover
     *     wp rms-backup restore-recover --rollback
     *     wp rms-backup restore-recover --maintenance-off
     *
     * @subcommand restore-recover
     * @when after_wp_load
     */
    public function restore_recover($args, $assoc_args) {
        $status_file = Restore_Engine::get_status_file_path();
        $maint_file = Restore_Engine::get_maintenance_file_path();
        $guard_file = Restore_Engine::get_guard_file_path();

        if (!empty($assoc_args['maintenance-off'])) {
            $lease = 'recovery_' . bin2hex(random_bytes(8));
            try {
                Backup_Engine::acquire_lock($lease);
                try {
                    Restore_Engine::deactivate_maintenance_guard();
                    Restore_Engine::clear_status_file();
                } catch (\Throwable $error) {
                    $primary_error = $error;
                    throw $error;
                } finally {
                    Backup_Engine::release_lock($lease, $primary_error ?? null);
                }
            } catch (\Throwable $error) {
                self::console_message('error', $error->getMessage());
                return;
            }
            self::console_message('success', 'Maintenance mode lifted and restore guards removed.');
            return;
        }

        if (!empty($assoc_args['rollback'])) {
            if (!file_exists($status_file)) {
                self::console_message('error', 'Cannot rollback: no restore status found.');
            }
            $status = json_decode((string) @file_get_contents($status_file), true) ?: [];
            $safety_id = $status['safety_snapshot_id'] ?? '';
            if (!is_string($safety_id) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $safety_id)) {
                self::console_message('error', 'Cannot rollback: missing or invalid safety_snapshot_id.');
                return;
            }

            self::console_message('log', sprintf('Rolling back to Safety Snapshot %s...', $safety_id));
            try {
                $verification = Restore_Engine::verify_backup($safety_id, true, [
                    'passphrase' => $assoc_args['passphrase'] ?? '',
                ]);
                if (($verification['status'] ?? '') !== 'valid') {
                    throw new \RuntimeException('Safety snapshot verification failed.');
                }
                // WordPress is loaded: use owner callbacks, never the autonomous
                // file-only tool. Do not recursively snapshot the failed restore.
                $restore = new Restore_Engine($safety_id);
                $restore->restore([
                    'skip_safety_snapshot' => true,
                    'auto_migrate_url' => false,
                    'apply_deletions' => false,
                    'passphrase' => $assoc_args['passphrase'] ?? '',
                ]);
                Restore_Engine::clear_status_file();
                self::console_message('success', 'Safety snapshot restored through the regular restore engine.');
            } catch (\Throwable $e) {
                // Keep the original recovery pointer available for another try.
                Restore_Engine::write_status_file('failed', array_merge($status, [
                    'error' => $e->getMessage(),
                    'safety_snapshot_id' => $safety_id,
                ]));
                self::console_message('error', $e->getMessage());
            }
            return;
        }

        // Default: display status
        self::console_message('log', '=== RMS Backup Restore Status ===');
        self::console_message('log', sprintf('.maintenance: %s', file_exists($maint_file) ? 'ACTIVE' : 'INACTIVE'));
        self::console_message('log', sprintf('Restore Guard: %s', file_exists($guard_file) ? 'ACTIVE' : 'INACTIVE'));

        if (file_exists($status_file)) {
            $status = json_decode((string) @file_get_contents($status_file), true) ?: [];
            self::console_message('log', sprintf('Phase: %s', $status['phase'] ?? 'unknown'));
            self::console_message('log', sprintf('Backup ID: %s', $status['backup_id'] ?? 'none'));
            self::console_message('log', sprintf('Safety Snapshot ID: %s', $status['safety_snapshot_id'] ?? 'none'));
            if (!empty($status['error'])) {
                self::console_message('warning', sprintf('Error: %s', $status['error']));
            }
        } else {
            self::console_message('log', 'No active restore in progress.');
        }
    }
/**
     * Rotates old local backups.
     *
     * ## OPTIONS
     *
     * [--keep=<n>]
     * : Recent restore points to retain, plus required incremental bases (defaults to keep_backups).
     *
     * [--dry-run]
     * : Simulates rotation without deleting any files.
     *
     * ## EXAMPLES
     *
     *     wp rms-backup rotate
     *     wp rms-backup rotate --keep=3
     *     wp rms-backup rotate --dry-run
     *     wp rms-backup rotate --keep=5 --dry-run
     *
     * @subcommand rotate
     * @when after_wp_load
     */
    public function rotate($args, $assoc_args) {
        $dry_run = !empty($assoc_args['dry-run']);
        $keep = isset($assoc_args['keep']) ? (int) $assoc_args['keep'] : null;

        if ($keep !== null && $keep <= 0) {
            self::console_message('error', '--keep must be a positive integer.');
        }

        if ($dry_run) {
            self::console_message('log', \WP_CLI::colorize('%Y[DRY RUN] Simulating backup retention rotation...%n'));
        } else {
            self::console_message('log', 'Rotating old backups according to retention limit...');
        }

        $engine = new Backup_Engine();
        $res = $engine->rotate_backups($dry_run, $keep);

        self::console_message('log', sprintf('Retention limit: %d recent restore points, plus required incremental bases.', $res['limit']));
        $chain_paused = !empty($res['local_skipped_chain']) || !empty($res['remote_skipped_chain']);
        if (!empty($res['local_skipped_chain'])) { self::console_message('warning', 'Local rotation paused: incremental dependencies could not be verified.'); }
        if (!empty($res['remote_skipped_chain'])) { self::console_message('warning', 'Remote rotation paused: incremental dependencies could not be verified.'); }

        if ($res['remote_skipped_truncated']) {
            self::console_message('warning', 'Remote rotation skipped: cloud listing was incomplete or truncated.');
        }

        if (!empty($res['remote_skipped_other_site'])) {
            self::console_message('log', sprintf('Remote backups skipped (belong to other sites): %d (%s)', count($res['remote_skipped_other_site']), implode(', ', $res['remote_skipped_other_site'])));
        }

        $local_count = count($res['local_deleted']);
        $remote_count = count($res['remote_deleted']);
        $failed = array_merge($res['local_failed'] ?? [], $res['remote_failed'] ?? []);
        if ($failed) {
            self::console_message('error', 'Rotation incomplete; deletion not confirmed: ' . implode(', ', $failed));
            return;
        }

        if ($local_count === 0 && $remote_count === 0) {
            if ($chain_paused) { self::console_message('warning', 'No archives deleted; rotation needs verified incremental dependencies.'); return; }
            self::console_message('success', $dry_run ? 'Dry run complete: no backups exceed retention limit.' : 'No backups exceed retention limit.');
            return;
        }

        if ($local_count > 0) {
            $action_word = $dry_run ? 'Would delete local' : 'Deleted local';
            self::console_message('log', sprintf('%s: %s', $action_word, implode(', ', $res['local_deleted'])));
        }

        if ($remote_count > 0) {
            $action_word = $dry_run ? 'Would delete remote' : 'Deleted remote';
            self::console_message('log', sprintf('%s: %s', $action_word, implode(', ', $res['remote_deleted'])));
        }

        $msg = $dry_run
            ? sprintf('Dry run complete. Would delete %d local and %d remote backups.', $local_count, $remote_count)
            : sprintf('Rotation complete. Deleted %d local and %d remote backups.', $local_count, $remote_count);

        self::console_message($chain_paused ? 'warning' : 'success', $msg . ($chain_paused ? ' Some rotation remains paused for dependency verification.' : ''));
    }
}
