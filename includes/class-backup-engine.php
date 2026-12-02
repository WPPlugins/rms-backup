<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-local-paths.php';
require_once __DIR__ . '/class-archiver.php';

/**
 * Class Backup_Engine
 * 
 * The main orchestrator for the backup process.
 * Coordinates concurrency locks, disk space verification, SQLite online hot snapshots,
 * MySQL database exporting, file scanning, multi-part archiving, and remote distribution.
 */
class Backup_Engine {
    /** A complete local archive must survive later remote/publication failures. */
    private $retain_completed_archive = false;
    /** @var string Unique ID for the current backup session */
    private $backup_id;

    /** @var string Path to the temporary directory for the current backup */
    private $temp_dir;

    /** @var array Plugin settings */
    private $settings;
    private static $active_lock = null;
    private $safety_snapshot = false;

    /** @var int Stale lock timeout in seconds (15 minutes) */
    const LOCK_TTL = 900;

    /** @var int Minimum free disk space required to start a backup (50 MB) */
    const MIN_FREE_SPACE_BYTES = 52428800;

    /**
     * Returns default plugin settings.
     *
     * @return array
     */
    public static function get_default_settings() {
        return [
            'split_size' => 100, // MB
            'keep_backups' => 5,
            'db_chunk_size' => 500,
            'backup_db' => true,
            'backup_sqlite' => true,
            'backup_files' => true,
            'incremental_files' => false,
            'incremental_since' => 0,
            'only_wp_tables' => false,
            'pre_update_backup' => false,
            'delete_local_after_upload' => false,
            'delete_data_on_uninstall' => false,
            'exclusions' => '',
            'external_sqlite_paths' => '',
            'schedule_interval' => 'daily',
            'fast_schedule_interval' => 'disabled',
            'ftp_enabled' => false,
            's3_enabled' => false,
            'gdrive_enabled' => false,
            'notify_email' => '',
            'notify_on_success' => false,
            'notify_on_error' => true,
            'telegram_bot_token' => '',
            'telegram_chat_id' => '',
            'encryption_enabled' => false,
        ];
    }

    /**
     * Converts a high-level backup scope profile name into runtime setting overrides.
     *
     * Supported profiles:
     * - 'default'                : Use saved settings as-is
     * - 'full'                   : MySQL + SQLite + All Files (updates incremental baseline)
     * - 'incremental'            : MySQL + SQLite + Changed Files since last baseline
     * - 'only-db'                : MySQL Database only
     * - 'only-sqlite'            : SQLite Hot Snapshots only
     * - 'db-sqlite'              : MySQL Database + SQLite Hot Snapshots (no files)
     * - 'only-files'             : All WordPress Files only (updates incremental baseline)
     * - 'only-files-incremental' : Changed WordPress Files only since last baseline
     *
     * @param string $scope Profile identifier.
     * @return array<string, mixed>
     */
    public static function resolve_scope_overrides($scope) {
        $scope = sanitize_key((string) $scope);
        switch ($scope) {
            case 'full':
                return [
                    'backup_db' => true,
                    'backup_sqlite' => true,
                    'backup_files' => true,
                    'incremental_files' => false,
                ];
            case 'incremental':
                return [
                    'backup_db' => true,
                    'backup_sqlite' => true,
                    'backup_files' => true,
                    'incremental_files' => true,
                ];
            case 'only-db':
                return [
                    'backup_db' => true,
                    'backup_sqlite' => false,
                    'backup_files' => false,
                    'incremental_files' => false,
                ];
            case 'only-sqlite':
                return [
                    'backup_db' => false,
                    'backup_sqlite' => true,
                    'backup_files' => false,
                    'incremental_files' => false,
                ];
            case 'db-sqlite':
                return [
                    'backup_db' => true,
                    'backup_sqlite' => true,
                    'backup_files' => false,
                    'incremental_files' => false,
                ];
            case 'only-files':
                return [
                    'backup_db' => false,
                    'backup_sqlite' => false,
                    'backup_files' => true,
                    'incremental_files' => false,
                ];
            case 'only-files-incremental':
                return [
                    'backup_db' => false,
                    'backup_sqlite' => false,
                    'backup_files' => true,
                    'incremental_files' => true,
                ];
            default:
                return [];
        }
    }

    /**
     * Backup_Engine constructor.
     * Initializes the backup ID, temporary directory, and loads settings.
     *
     * @param string|null $backup_id         Optional existing backup ID for multi-step jobs.
     * @param array       $override_settings Optional runtime overrides (e.g. for selective/incremental backup).
     */
    public function __construct($backup_id = null, array $override_settings = []) {
        if ($backup_id !== null) {
            if (!is_string($backup_id) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $backup_id)) {
                throw new \InvalidArgumentException('Invalid Backup ID format.');
            }
            $this->backup_id = $backup_id;
        } else {
            $random_suffix = strtolower(wp_generate_password(8, false, false));
            $this->backup_id = gmdate('Y-m-d_H-i-s') . '_' . $random_suffix;
        }
        $this->temp_dir = RMS_BACKUP_UPLOAD_DIR . '/' . $this->backup_id;
        $saved = wp_parse_args(
            get_option('rms_backup_settings', []),
            self::get_default_settings()
        );
        $this->settings = array_merge($saved, $override_settings);
    }

    /** Reserve a fresh directory before any mutation; failure never adopts existing data. */
    private function reserve_backup_directory(): void {
        $target = Local_Paths::resolve(RMS_BACKUP_UPLOAD_DIR, $this->backup_id);
        if (!@mkdir($target, 0700)) { throw new \RuntimeException('Cannot reserve a new backup directory; existing data is retained.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Reserves one new private (0700) directory and must fail if it already exists; wp_mkdir_p() succeeds on existing directories.
        $this->temp_dir = $target;
        try { Local_Paths::write_text($target, 'index.php', "<?php\n// Silence is golden.\n"); }
        catch (\Throwable $e) { self::delete_directory($target); throw $e; }
    }

    /** Resolve secrets from runtime overrides, constants or environment, never the database. */
    public function get_encryption_passphrase(): ?string {
        if (!empty($this->settings['passphrase'])) {
            return (string) $this->settings['passphrase'];
        }
        return Archive_Crypto::get_passphrase();
    }

    /**
     * Checks whether archive encryption was requested and refuses an unavailable runtime.
     *
     * @return bool
     */
    public function is_encryption_enabled(): bool {
        if (empty($this->settings['encryption_enabled'])) {
            return false;
        }
        if (!Archive_Crypto::is_available()) {
            throw new \RuntimeException(__('Encryption is enabled, but the Sodium extension is unavailable.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        return true;
    }

    /**
     * Encrypts all archive parts using streaming authenticated encryption.
     *
     * @param array  $parts List of archive part paths.
     * @param string $passphrase Validated encryption passphrase.
     * @return array Updated list of encrypted part paths.
     * @throws \RuntimeException If passphrase verification fails.
     */
    public function encrypt_archive_parts(array $parts, string $passphrase): array {
        if (!Archive_Crypto::verify_passphrase($passphrase)) {
            throw new \RuntimeException(__('Invalid encryption passphrase. Round-trip verification failed.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $encrypted_parts = [];
        foreach ($parts as $part_path) {
            if (!file_exists($part_path)) {
                continue;
            }
            if (Archive_Crypto::is_encrypted_file($part_path)) {
                $encrypted_parts[] = $part_path;
                continue;
            }

            $enc_path = $part_path . '.enc';
            Archive_Crypto::encrypt_file($part_path, $enc_path, $passphrase);
            // Never report encrypted success while an unlisted plaintext copy remains.
            if (!@Local_Paths::delete_file($part_path)) {
                throw new \RuntimeException(__('Encrypted archive was created, but its plaintext source could not be removed. Backup is incomplete; protect the storage directory and retry.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
            $encrypted_parts[] = $enc_path;
            Logger::info(sprintf('Encrypted archive part: %s -> %s', basename($part_path), basename($enc_path)));
        }
        return $encrypted_parts;
    }

    /**
     * Returns the current backup ID.
     *
     * @return string
     */
    public function get_backup_id() {
        return $this->backup_id;
    }

    /**
     * Acquires or refreshes a concurrency lock for the given job ID.
     *
     * @param string $job_id Active job identifier.
     * @throws \RuntimeException If another backup/restore job holds an active lock.
     */
    public static function acquire_lock($job_id) {
        if (!is_string($job_id) || $job_id === '' || strlen($job_id) > 512 || strpos($job_id, "\0") !== false) {
            throw new \RuntimeException('Invalid backup process owner.');
        }
        if (is_array(self::$active_lock)) {
            if (self::$active_lock['job_id'] === $job_id) { return; }
            throw new \RuntimeException('Another backup job owns this process lease.');
        }
        if (!file_exists(RMS_BACKUP_UPLOAD_DIR)) {
            wp_mkdir_p(RMS_BACKUP_UPLOAD_DIR);
        }

        $lock_file = RMS_BACKUP_UPLOAD_DIR . '/backup.lock';
        clearstatcache(true, $lock_file);
        if (is_link($lock_file) || (file_exists($lock_file) && !is_file($lock_file))) {
            throw new \RuntimeException('Backup process lock must be a regular file.');
        }
        $fp = @fopen($lock_file, 'c+'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Backup process lock: the handle stays open for flock(); WP_Filesystem cannot hold locks.
        if (!$fp) {
            throw new \RuntimeException('Cannot open the backup process lock.');
        }
        $locked = false;
        try {
            // Validate the opened inode before truncating; never trust only the pathname.
            $opened = fstat($fp);
            clearstatcache(true, $lock_file);
            $named = @lstat($lock_file);
            if (!$opened || !$named || ($opened['mode'] & 0170000) !== 0100000
                || $opened['ino'] !== $named['ino'] || $opened['dev'] !== $named['dev']
                || $opened['nlink'] !== 1 || !@Local_Paths::set_permissions($lock_file, 0600)) {
                throw new \RuntimeException('Cannot establish a private regular backup process lock.');
            }
            if (!@flock($fp, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException(__('Another backup or restore process is currently holding an active filesystem lock.', 'rms-backup'));
            }
            $locked = true;
            $raw = stream_get_contents($fp, 4097);
            if ($raw === false || strlen($raw) > 4096) {
                throw new \RuntimeException('Backup process lock metadata is unreadable or oversized.');
            }
            $data = $raw !== '' ? json_decode($raw, true) : null;
            if ($raw !== '' && (json_last_error() !== JSON_ERROR_NONE || !is_array($data)
                || !isset($data['job_id'], $data['updated_at']) || !is_string($data['job_id']) || $data['job_id'] === ''
                || strlen($data['job_id']) > 512 || strpos($data['job_id'], "\0") !== false
                || !is_int($data['updated_at']) || $data['updated_at'] < 0
                || (isset($data['pid']) && (!is_int($data['pid']) || $data['pid'] < 0)))) {
                throw new \RuntimeException('Backup process lock ownership metadata is malformed.');
            }
            if ($data !== null && $data['job_id'] !== $job_id && (time() - $data['updated_at']) < self::LOCK_TTL) {
                throw new \RuntimeException(sprintf(
                    /* translators: Active job identifier. */ __('Another backup or restore job (%s) is already in progress. Please wait for it to finish.', 'rms-backup'),
                    $data['job_id']
                ));
            }
            $payload = wp_json_encode([
                'job_id' => $job_id,
                'pid' => function_exists('getmypid') ? getmypid() : 0,
                'updated_at' => time(),
            ]);
            if (!is_string($payload) || $payload === '' || strlen($payload) > 4096
                || !ftruncate($fp, 0) || !rewind($fp) || fwrite($fp, $payload) !== strlen($payload) || !fflush($fp)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Backup process lock: the handle stays open for flock(); WP_Filesystem cannot hold locks.
                throw new \RuntimeException('Cannot persist backup process ownership.');
            }
            // Keep the OS lease through the operation/request, not just the metadata write.
            self::$active_lock = ['job_id' => $job_id, 'handle' => $fp];
        } catch (\Throwable $primary) {
            $cleanup = null;
            if ($locked) {
                try { if (!flock($fp, LOCK_UN)) { throw new \RuntimeException('Cannot unlock failed backup process lease.'); } }
                catch (\Throwable $error) { $cleanup = $error; }
            }
            try { if (!fclose($fp)) { throw new \RuntimeException('Cannot close failed backup process lease.'); } } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Backup process lock: the handle stays open for flock(); WP_Filesystem cannot hold locks.
            catch (\Throwable $error) { $cleanup = $cleanup ?? $error; }
            if ($cleanup !== null) { throw new \RuntimeException($primary->getMessage() . ' Backup process lease cleanup also failed.', 0, $primary); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            throw $primary;
        }
    }

    /**
     * Releases the concurrency lock if owned by the specified job ID.
     *
     * @param string $job_id Job identifier.
     * @param \Throwable|null $primary_error Existing operation failure to retain as the cause if cleanup also fails.
     * @throws \RuntimeException If metadata cleanup, unlock or descriptor close fails.
     */
    public static function release_lock($job_id, ?\Throwable $primary_error = null) {
        if (!is_array(self::$active_lock) || self::$active_lock['job_id'] !== $job_id) { return; }
        $fp = self::$active_lock['handle'];
        // A failed native close must not leave stale process-local ownership.
        self::$active_lock = null;
        $failure = null;
        foreach ([
            static function () use ($fp) { return ftruncate($fp, 0); },
            static function () use ($fp) { return fflush($fp); },
            static function () use ($fp) { return flock($fp, LOCK_UN); },
            static function () use ($fp) { return fclose($fp); }, // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Backup process lock: the handle stays open for flock(); WP_Filesystem cannot hold locks.
        ] as $cleanup) {
            try { if (!$cleanup()) { throw new \RuntimeException('Cannot release backup process lease.'); } }
            catch (\Throwable $error) { $failure = $failure ?? $error; }
        }
        if ($failure !== null) {
            throw new \RuntimeException('Backup process lease cleanup failed.', 0, $primary_error ?? $failure); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    /**
     * Verifies that sufficient free disk space exists before starting a backup or restore.
     *
     * @param int $required_bytes Minimum required free space in bytes.
     * @param string|null $path Optional destination; defaults to backup storage.
     * @throws \RuntimeException If disk space is critically low.
     */
    public static function verify_disk_space($required_bytes = self::MIN_FREE_SPACE_BYTES, ?string $path = null) {
        if (!is_int($required_bytes) || $required_bytes < 0) { throw new \RuntimeException('Invalid required disk-space value.'); }
        if (!function_exists('disk_free_space')) {
            return;
        }
        $target = $path ?? RMS_BACKUP_UPLOAD_DIR;
        if ($target === '') { throw new \RuntimeException('Disk-space target is empty.'); }
        while (!is_dir($target)) {
            $parent = dirname($target);
            if ($parent === $target || $parent === '.') { throw new \RuntimeException('Disk-space target has no existing parent directory.'); }
            $target = $parent;
        }
        $free = @disk_free_space($target);
        if ($free !== false && $free >= 0 && $free < $required_bytes) {
            throw new \RuntimeException(sprintf(
                /* translators: 1: available disk space; 2: required disk space. */ __('Insufficient disk space: %1$s available, at least %2$s required.', 'rms-backup'), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
                size_format($free), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
                size_format($required_bytes) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            ));
        }
    }

    /**
     * Refuses to write archives unless the storage directory has deny rules
     * (.htaccess, web.config) and index.php. Lite performs no HTTP requests.
     *
     * @param array $settings Runtime settings (unused).
     * @throws \RuntimeException If the protection files cannot be confirmed.
     */
    public static function verify_storage_security(array $settings = []) {
        try { Local_Paths::require_storage_guards(Storage_Locator::get_storage_dir()); }
        catch (\RuntimeException $error) {
            throw new \RuntimeException(__('Backup storage protection files (.htaccess, web.config, index.php) are missing or do not deny access. Check that the uploads directory is writable.', 'rms-backup'), 0, $error); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    /**
     * Initializes a chunked step-by-step backup job for AJAX progress tracking.
     *
     * @return array Job status payload.
     * @throws \RuntimeException If backup cannot be initialized.
     */
    public function init_step_job() {
        $backup_db = !empty($this->settings['backup_db']);
        $backup_sqlite = !empty($this->settings['backup_sqlite']);
        $backup_files = !empty($this->settings['backup_files']);
        $incremental_files = !empty($this->settings['incremental_files']);
        $incremental_since = (int) ($this->settings['incremental_since'] ?? 0);

        if (!$backup_db && !$backup_sqlite && !$backup_files) {
            throw new \RuntimeException(__('Nothing to backup: Database, SQLite, and Files backups are all disabled.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $encryption_requested = $this->is_encryption_enabled();
        self::verify_disk_space();
        self::verify_storage_security($this->settings);
        self::acquire_lock($this->backup_id);

        $owns_directory = false;
        try {
        $this->reserve_backup_directory();
        $owns_directory = true;

        Logger::info(sprintf('Initializing backup session %s...', $this->backup_id));

        // 1. Create consistent SQLite hot snapshots when SQLite backup is enabled, and always gather live paths to exclude from raw scanner
        $sqlite_manager = new SQLite_Manager();
        $excluded_live_sqlite = $sqlite_manager->get_excluded_live_paths();
        $sqlite_files = [];
        $sqlite_store_ids = [];
        $sqlite_skipped = [];

        if ($backup_sqlite) {
            $snap_res = $sqlite_manager->create_snapshots($this->temp_dir);
            $sqlite_files = $snap_res['files'] ?? [];
            $sqlite_store_ids = array_keys($snap_res['manifest']['stores'] ?? []);
            $sqlite_skipped = $snap_res['manifest']['skipped_stores'] ?? [];
            if (!$backup_db && !$backup_files && empty($sqlite_store_ids)) {
                throw new \RuntimeException(__('No active SQLite databases were discovered on this site for SQLite-only backup.', 'rms-backup'));
            }
        }

        $files = [];
        // Prepend SQLite snapshot files so they are packed into the archive under sqlite/...
        foreach ($sqlite_files as $sf) {
            $files[] = [
                'full_path' => $sf,
                'relative_path' => 'sqlite/' . basename($sf),
            ];
        }

        $inc_meta = [
            'incremental' => false,
            'base_backup_id' => '',
            'changed_files_count' => 0,
            'deleted_files_count' => 0,
        ];

        if ($backup_files) {
            $scanner = new File_Scanner($this->settings['exclusions'] ?? '', $excluded_live_sqlite);
            if ($incremental_files) {
                $inc_res = $scanner->get_incremental_files($incremental_since);
                $scanned_files = $inc_res['changed_files'];
                $inc_meta = [
                    'incremental' => true,
                    'is_initial_baseline' => $inc_res['is_initial_baseline'],
                    'base_backup_id' => $inc_res['base_backup_id'],
                    'since_timestamp' => $incremental_since,
                    'changed_files_count' => count($inc_res['changed_files']),
                    'deleted_files_count' => count($inc_res['deleted_files']),
                    'deleted_files' => $inc_res['deleted_files'],
                    'total_scanned' => $inc_res['total_scanned'],
                ];

                $inc_manifest_file = $this->temp_dir . '/incremental-manifest.json';
                Local_Paths::write_metadata_json($this->temp_dir, 'incremental-manifest.json', $inc_meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
                $files[] = [
                    'full_path' => $inc_manifest_file,
                    'relative_path' => 'incremental-manifest.json',
                ];

                Local_Paths::write_json($this->temp_dir, 'pending-file-index.json', $inc_res['full_index'], JSON_UNESCAPED_SLASHES);
            } else {
                $scanned_files = $scanner->get_files();
                Local_Paths::write_json($this->temp_dir, 'pending-file-index.json', $scanned_files, JSON_UNESCAPED_SLASHES);
            }
            $files = array_merge($files, $scanned_files);
        }

        if (!empty($files)) {
            Local_Paths::write_json($this->temp_dir, 'filelist.json', $files);
        }

        $storage_manager = new Storage_Manager($this->settings);
        $remote_status = [];
        foreach ($storage_manager->get_provider_names() as $name) {
            $remote_status[$name] = true;
        }

        $job = [
            'id' => $this->backup_id,
            'phase' => $backup_db ? 'db' : 'archive',
            'encryption_requested' => $encryption_requested,
            'backup_db' => $backup_db,
            'backup_sqlite' => $backup_sqlite,
            'sqlite_stores' => $sqlite_store_ids,
            'sqlite_skipped' => $sqlite_skipped,
            'backup_files' => $backup_files,
            'incremental_meta' => $inc_meta,
            'db_done' => false,
            'db_queued_in_zip' => false,
            'total_files' => count($files),
            'file_index' => 0,
            'current_part' => 1,
            'current_part_size' => 0,
            'parts' => [],
            'upload_index' => 0,
            'remote' => $remote_status,
        ];

        $this->save_job_state($job);

        return [
            'job_id' => $this->backup_id,
            'done' => false,
            'progress' => 10,
            'message' => $backup_db
                ? sprintf(/* translators: Number of SQLite stores. */ __('Prepared %d SQLite stores & scanned files. Exporting MySQL database...', 'rms-backup'), count($sqlite_store_ids))
                : sprintf(/* translators: Number of items. */ __('Prepared %d items. Starting archive creation...', 'rms-backup'), count($files)),
        ];
        } catch (\Throwable $e) {
            try { if ($owns_directory) { self::delete_directory($this->temp_dir); } }
            catch (\Throwable $cleanup) { throw new \RuntimeException('Backup failure cleanup also failed.', 0, $e); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            finally { self::release_lock($this->backup_id, $e); }
            throw $e;
        }
    }

    /**
     * Executes the next step of an active chunked backup job.
     *
     * @return array Job status payload.
     * @throws \RuntimeException If job fails or state is missing.
     */
    public function run_step_job() {
        if (function_exists('set_time_limit')) { @set_time_limit(0); } // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A backup or restore step started by an administrator may run longer than max_execution_time; WordPress has no API for this.
        if (function_exists('ignore_user_abort')) { @ignore_user_abort(true); }

        self::acquire_lock($this->backup_id);

        $job_file = $this->temp_dir . '/job.json';
        if (!file_exists($job_file)) {
            $error = new \RuntimeException(__('Backup job state not found.', 'rms-backup'));
            self::release_lock($this->backup_id, $error);
            throw $error;
        }

        $job = json_decode((string) @file_get_contents($job_file), true);
        if (!is_array($job)) {
            $error = new \RuntimeException(__('Corrupted backup job state.', 'rms-backup'));
            self::release_lock($this->backup_id, $error);
            throw $error;
        }

        // A job created by an older release has no trustworthy encryption
        // intent. Preserve it for inspection instead of silently publishing it.
        if (!array_key_exists('encryption_requested', $job) || !is_bool($job['encryption_requested'])) {
            $error = new \RuntimeException(__('This older backup job has no verified encryption setting. Start a new backup; the existing job files were retained.', 'rms-backup'));
            self::release_lock($this->backup_id, $error);
            throw $error;
        }
        if ($job['encryption_requested'] && in_array($job['phase'] ?? '', ['upload', 'finalize'], true) && ($job['encrypted'] ?? null) !== true) {
            $error = new \RuntimeException(__('The backup job has no confirmed encryption result. Job files were retained.', 'rms-backup'));
            self::release_lock($this->backup_id, $error);
            throw $error;
        }
        if ($job['encryption_requested'] && in_array($job['phase'] ?? '', ['upload', 'finalize'], true)) {
            $parts = $job['parts'] ?? null;
            $encrypted_parts = is_array($parts) && count($parts) > 0;
            if ($encrypted_parts) {
                foreach ($parts as $part) {
                    if (!is_string($part) || !Archive_Crypto::is_encrypted_file($part)) { $encrypted_parts = false; break; }
                }
            }
            if (!$encrypted_parts) {
                $error = new \RuntimeException(__('An encrypted backup part is missing or is not encrypted. Job files were retained.', 'rms-backup'));
                self::release_lock($this->backup_id, $error);
                throw $error;
            }
        }
        $this->settings['encryption_enabled'] = $job['encryption_requested'];

        $sql_file = $this->temp_dir . '/database.sql';

        try {
            if (in_array($job['phase'] ?? '', ['db', 'archive'], true)) { $this->is_encryption_enabled(); }
            // These phases operate on closed archive parts. A remote/index
            // failure must not delete the only completed local recovery copy.
            if (in_array($job['phase'] ?? '', ['upload', 'finalize'], true)) { $this->retain_completed_archive = true; }
            // Phase 1: Database Export
            if ($job['phase'] === 'db') {
                $db_exporter = new DB_Exporter(
                    $sql_file,
                    (int) ($this->settings['db_chunk_size'] ?? 500),
                    !empty($this->settings['only_wp_tables'])
                );
                if (!$db_exporter->export()) {
                    throw new \RuntimeException(__('Database export failed.', 'rms-backup'));
                }
                $job['db_done'] = true;
                $job['phase'] = 'archive';
                $this->save_job_state($job);

                Logger::info(sprintf('Database exported for backup %s.', $this->backup_id));

                return [
                    'job_id' => $this->backup_id,
                    'done' => false,
                    'progress' => 35,
                    'message' => __('Database exported. Packing archive parts...', 'rms-backup'),
                ];
            }

            // Phase 2: Batch Archiving
            if ($job['phase'] === 'archive') {
                $split_bytes = max(1, (int) ($this->settings['split_size'] ?? 100)) * 1024 * 1024;
                $batch_size = 300;

                if (!class_exists('\\ZipArchive')) {
                    throw new \RuntimeException(__('PHP ZipArchive extension is required.', 'rms-backup'));
                }

                $part_num = (int) $job['current_part'];
                $part_size = (int) $job['current_part_size'];
                $part_path = $this->temp_dir . '/backup_part' . $part_num . '.zip';

                $zip = new \ZipArchive();
                $flags = file_exists($part_path) ? \ZipArchive::CREATE : (\ZipArchive::CREATE | \ZipArchive::OVERWRITE);
                if ($zip->open($part_path, $flags) !== true) {
                    throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Failed to open ZIP part: %s', 'rms-backup'), basename($part_path)));
                }

                // Add database.sql on the first archive batch if present
                if ($job['db_done'] && !$job['db_queued_in_zip']) {
                    $sql_size = Archiver::source_size($sql_file, 'database.sql');
                    if ($zip->addFile($sql_file, 'database.sql')) {
                        $part_size += $sql_size;
                        $job['db_queued_in_zip'] = true;
                        if (!in_array($part_path, $job['parts'], true)) {
                            $job['parts'][] = $part_path;
                        }
                    } else {
                        throw new \RuntimeException('Failed to queue database.sql in ZIP archive.');
                    }
                }

                $files = [];
                $filelist_path = $this->temp_dir . '/filelist.json';
                if (file_exists($filelist_path)) {
                    $files = json_decode((string) file_get_contents($filelist_path), true);
                    if (!is_array($files)) { throw new \RuntimeException('Corrupted backup file list.'); }
                }
                if (count($files) !== (int) $job['total_files']) { throw new \RuntimeException('Backup file list is missing or incomplete.'); }

                $total_files = count($files);
                $idx = (int) $job['file_index'];
                $processed = 0;

                while ($idx < $total_files && $processed < $batch_size) {
                    $file = $files[$idx];
                    $idx++;
                    $processed++;

                    $full_path = $file['full_path'] ?? '';
                    $rel_path = str_replace('\\', '/', $file['relative_path'] ?? '');
                    $fsize = Archiver::source_size($full_path, $rel_path);
                    if ($part_size + $fsize > $split_bytes && $part_size > 0) {
                        if (!$zip->close()) {
                            throw new \RuntimeException(__('Failed to write ZIP archive part to disk.', 'rms-backup'));
                        }
                        $part_num++;
                        $part_size = 0;
                        $part_path = $this->temp_dir . '/backup_part' . $part_num . '.zip';
                        $zip = new \ZipArchive();
                        if ($zip->open($part_path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
                            throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Failed to open new ZIP part: %s', 'rms-backup'), basename($part_path)));
                        }
                    }

                    if ($zip->addFile($full_path, $rel_path)) {
                        $part_size += $fsize;
                        if (!in_array($part_path, $job['parts'], true)) {
                            $job['parts'][] = $part_path;
                        }
                    } else {
                        throw new \RuntimeException('Failed to queue selected file in ZIP archive.');
                    }
                }

                if (!$zip->close()) {
                    throw new \RuntimeException(__('Failed to close ZIP archive part.', 'rms-backup'));
                }

                // Now that ZipArchive::close() has flushed database.sql into part 1, remove temporary SQL file
                if ($job['db_queued_in_zip'] && file_exists($sql_file)) {
                    @Local_Paths::delete_file($sql_file);
                }

                $job['file_index'] = $idx;
                $job['current_part'] = $part_num;
                $job['current_part_size'] = $part_size;

                if ($idx >= $total_files) {
                    if (file_exists($filelist_path)) {
                        @Local_Paths::delete_file($filelist_path);
                    }
                    if (file_exists($this->temp_dir . '/incremental-manifest.json')) {
                        @Local_Paths::delete_file($this->temp_dir . '/incremental-manifest.json');
                    }
                    if (is_dir($this->temp_dir . '/sqlite')) {
                        self::delete_directory($this->temp_dir . '/sqlite');
                    }

                    if ($this->is_encryption_enabled()) {
                        $passphrase = $this->get_encryption_passphrase();
                        if (!$passphrase) {
                            throw new \RuntimeException(__('Encryption is enabled, but no passphrase was provided.', 'rms-backup'));
                        }
                        $job['parts'] = $this->encrypt_archive_parts($job['parts'], $passphrase);
                        $job['encrypted'] = true;
                    }

                    $job['phase'] = !empty($job['remote']) ? 'upload' : 'finalize';
                    $this->retain_completed_archive = true;
                    $this->save_job_state($job);

                    return [
                        'job_id' => $this->backup_id,
                        'done' => false,
                        'progress' => 75,
                        'message' => !empty($job['remote'])
                            ? __('Archive parts created. Uploading to remote storage...', 'rms-backup')
                            : __('Archive parts created. Finalizing backup...', 'rms-backup'),
                    ];
                }

                $this->save_job_state($job);
                $ratio = $total_files > 0 ? ($idx / $total_files) : 1;
                $progress = (int) round(35 + ($ratio * 40));

                return [
                    'job_id' => $this->backup_id,
                    'done' => false,
                    'progress' => min(74, $progress),
                    'message' => sprintf(/* translators: 1: processed files; 2: total files. */ __('Archiving files (%1$d / %2$d)...', 'rms-backup'), $idx, $total_files),
                ];
            }

            // Phase 3: Remote Upload (1 part per step)
            if ($job['phase'] === 'upload') {
                $parts = $job['parts'] ?? [];
                $u_idx = (int) ($job['upload_index'] ?? 0);

                if ($u_idx < count($parts)) {
                    $part_file = $parts[$u_idx];
                    $storage_manager = new Storage_Manager($this->settings);
                    $part_res = $storage_manager->upload($part_file, $this->backup_id);

                    foreach ($job['remote'] as $prov => $previous) {
                        $job['remote'][$prov] = $previous === true && is_array($part_res) && ($part_res[$prov] ?? false) === true;
                    }

                    $u_idx++;
                    $job['upload_index'] = $u_idx;
                }

                if ($u_idx >= count($parts)) {
                    $job['phase'] = 'finalize';
                    $this->save_job_state($job);
                    return [
                        'job_id' => $this->backup_id,
                        'done' => false,
                        'progress' => 95,
                        'message' => __('Remote upload finished. Rotating old backups...', 'rms-backup'),
                    ];
                }

                $this->save_job_state($job);
                $ratio = count($parts) > 0 ? ($u_idx / count($parts)) : 1;
                $progress = (int) round(75 + ($ratio * 20));

                return [
                    'job_id' => $this->backup_id,
                    'done' => false,
                    'progress' => min(94, $progress),
                    'message' => sprintf(/* translators: 1: current part number; 2: total parts. */ __('Uploading part %1$d of %2$d to remote storage...', 'rms-backup'), $u_idx + 1, count($parts)),
                ];
            }

            // Phase 4: Finalize
            $pending_idx_path = $this->temp_dir . '/pending-file-index.json';
            if (!empty($job['backup_files']) && file_exists($pending_idx_path)) {
                $pending_idx = json_decode((string) @file_get_contents($pending_idx_path), true);
                if (is_array($pending_idx)) {
                    File_Scanner::save_incremental_index($this->backup_id, $pending_idx);
                }
                @Local_Paths::delete_file($pending_idx_path);
            }

            $this->finalize_backup(
                $job['backup_db'],
                $job['backup_files'],
                $job['parts'],
                $job['remote'],
                $job['sqlite_stores'] ?? [],
                $job['incremental_meta'] ?? [],
                !empty($job['encrypted']),
                $job['sqlite_skipped'] ?? []
            );

            if (file_exists($job_file)) {
                @Local_Paths::delete_file($job_file);
            }
            self::release_lock($this->backup_id);

            return [
                'job_id' => $this->backup_id,
                'done' => true,
                'progress' => 100,
                'partial' => !empty($job['sqlite_skipped']),
                'sqlite_skipped' => $job['sqlite_skipped'] ?? [],
                'message' => !empty($job['sqlite_skipped']) ? __('Backup is incomplete: some SQLite databases were skipped. Older backups were retained.', 'rms-backup') : __('Backup completed successfully!', 'rms-backup'),
            ];
        } catch (\Throwable $e) {
            try {
                if ($this->retain_completed_archive) {
                    // Retire the runnable job, not the complete local recovery copy.
                    Local_Paths::write_json($this->temp_dir, 'upload-error.json', [
                        'failed_at' => time(), 'message' => $e->getMessage(), 'local_archive_retained' => true,
                    ]);
                    if (is_file($job_file) && !Local_Paths::delete_file($job_file)) {
                        throw new \RuntimeException('Cannot retire failed remote upload job.', 0, $e);
                    }
                } else { self::delete_directory($this->temp_dir); }
                Logger::error(sprintf('Backup %s failed: %s', $this->backup_id, $e->getMessage()));
                Logger::notify(false, __('Backup Failed', 'rms-backup'), $e->getMessage());
            } catch (\Throwable $cleanup) {
                throw new \RuntimeException('Backup failure cleanup also failed.', 0, $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            } finally { self::release_lock($this->backup_id, $e); }
            throw new \RuntimeException($e->getMessage(), (int) $e->getCode(), $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    private function save_job_state($job) {
        Local_Paths::write_json($this->temp_dir, 'job.json', $job);
    }

    /**
     * Writes manifest, uploads manifest to remote storage, optionally removes local parts if uploaded to cloud, rotates old backups, and notifies.
     */
    private function finalize_backup($backup_db, $backup_files, $parts, $remote_results, array $sqlite_stores = [], array $incremental_meta = [], bool $is_encrypted = false, array $sqlite_skipped = []) {
        global $wpdb;
        if ($this->safety_snapshot && $sqlite_skipped) {
            throw new \RuntimeException(__('Cannot proceed with an incomplete SQLite safety snapshot.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $is_incremental = !empty($incremental_meta['incremental']);

        if ($backup_db && $backup_files) {
            $type_label = $is_incremental ? __('Incremental', 'rms-backup') : __('Full', 'rms-backup');
        } elseif ($backup_db) {
            $type_label = __('Database Only', 'rms-backup');
        } elseif ($backup_files) {
            $type_label = $is_incremental ? __('Incremental Files', 'rms-backup') : __('Files Only', 'rms-backup');
        } else {
            $type_label = __('SQLite Only', 'rms-backup');
        }

        if (!empty($sqlite_stores) && ($backup_db || $backup_files)) {
            $type_label .= sprintf(' + SQLite (%d)', count($sqlite_stores));
        } elseif (!empty($sqlite_stores)) {
            $type_label = sprintf(/* translators: Number of SQLite stores. */ __('SQLite Only (%d)', 'rms-backup'), count($sqlite_stores));
        }

        if ($is_encrypted) {
            $type_label .= ' ' . __('(Encrypted)', 'rms-backup');
        }
        if ($sqlite_skipped) {
            $type_label .= ' ' . __('(Incomplete SQLite)', 'rms-backup');
        }

        $total_bytes = 0;
        $part_sha256 = [];
        if (!$parts) { throw new \RuntimeException('Cannot finalize a backup without archive parts.'); }
        foreach ($parts as $p) {
            $name = basename($p);
            if (!preg_match('/^backup_part\d+\.zip(\.enc)?$/D', $name) || isset($part_sha256[$name]) || Local_Paths::resolve($this->temp_dir, $name) !== realpath($p)) {
                throw new \RuntimeException('Invalid or duplicate archive part during finalization.');
            }
            clearstatcache(true, $p);
            if (!is_file($p) || !is_readable($p) || ($bytes = filesize($p)) === false || $bytes < 1 || ($hash = hash_file('sha256', $p)) === false) {
                throw new \RuntimeException('Archive part is missing or unreadable during finalization.');
            }
            $total_bytes += $bytes;
            $part_sha256[$name] = $hash;
        }

        // A provider removed after parts were uploaded cannot receive the
        // manifest. Do not retain its earlier part-only success as a complete copy.
        $storage_manager = new Storage_Manager($this->settings);
        $active_providers = $storage_manager->get_provider_names();
        foreach ($remote_results as $name => $status) {
            if (!in_array($name, $active_providers, true)) { $remote_results[$name] = false; }
        }

        // Check if we should delete local ZIP parts after successful remote upload
        $local_deleted = false;

        $manifest = [
            'id' => $this->backup_id,
            'created_at' => current_time('mysql'),
            'type' => $type_label,
            'db' => (bool) $backup_db,
            'files' => (bool) $backup_files,
            'incremental' => $is_incremental,
            'encrypted' => (bool) $is_encrypted,
            'kdf' => $is_encrypted ? 'pbkdf2_sha256' : null,
            'cipher' => $is_encrypted ? 'xchacha20poly1305' : null,
            'base_backup_id' => (string) ($incremental_meta['base_backup_id'] ?? ''),
            'is_initial_baseline' => ($incremental_meta['is_initial_baseline'] ?? false) === true,
            'changed_files_count' => (int) ($incremental_meta['changed_files_count'] ?? 0),
            'deleted_files_count' => (int) ($incremental_meta['deleted_files_count'] ?? 0),
            'sqlite_stores' => array_values($sqlite_stores),
            'sqlite_skipped' => $sqlite_skipped,
            'partial' => !empty($sqlite_skipped),
            'site_url' => site_url(),
            'home_url' => home_url(),
            'table_prefix' => isset($wpdb->prefix) ? $wpdb->prefix : 'wp_',
            'size_bytes' => $total_bytes,
            'parts' => array_map('basename', $parts),
            'part_sha256' => $part_sha256,
            'site_id' => self::get_site_id(),
            'remote' => $remote_results,
            'local_deleted' => $local_deleted,
        ];
        $manifest_path = $this->temp_dir . '/manifest.json';
        // All parts are complete: even a manifest publication failure must not destroy them.
        $this->retain_completed_archive = true;
        Local_Paths::write_metadata_json($this->temp_dir, 'manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        // Upload manifest.json to remote storage so fresh sites can pull full metadata
        if (!empty($remote_results) && !$storage_manager->has_providers()) {
            throw new \RuntimeException('Remote providers changed before manifest publication. Local archive parts were retained.');
        }
        if ($storage_manager->has_providers() && is_file($manifest_path)) {
            $manifest_results = $storage_manager->upload($manifest_path, $this->backup_id);
            foreach ($storage_manager->get_provider_names() as $name) {
                $remote_results[$name] = ($remote_results[$name] ?? false) === true && ($manifest_results[$name] ?? false) === true;
            }
            $manifest['remote'] = $remote_results;
            Local_Paths::write_metadata_json($this->temp_dir, 'manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        }
        if (!empty($remote_results) && in_array(false, $remote_results, true)) {
            throw new \RuntimeException('Remote backup upload is incomplete. Local archive parts were retained.');
        }
        // Parts and manifest must both be confirmed before removing the local copy.
        if (!empty($this->settings['delete_local_after_upload']) && !empty($remote_results) && !$sqlite_skipped) {
            foreach ($parts as $p) {
                if (file_exists($p) && !Local_Paths::delete_file($p)) {
                    throw new \RuntimeException('Cannot remove local archive part after remote upload.');
                }
            }
            $manifest['local_deleted'] = true;
            Local_Paths::write_metadata_json($this->temp_dir, 'manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            Logger::info(sprintf('Deleted local archive parts for %s after successful remote upload.', $this->backup_id));
        }

        // An incomplete new archive must never evict an older complete recovery point.
        if (!$this->safety_snapshot && !$sqlite_skipped) { $this->rotate_backups(); }

        $summary_msg = sprintf(
            $sqlite_skipped ? 'Backup %s (%s) is incomplete. Size: %s, Parts: %d.' : 'Backup %s (%s) completed successfully. Size: %s, Parts: %d.',
            $this->backup_id,
            $type_label,
            size_format($total_bytes),
            count($parts)
        );
        if ($sqlite_skipped) { Logger::warn($summary_msg); } else { Logger::info($summary_msg); }
        if (!$this->safety_snapshot) { Logger::notify(!$sqlite_skipped, $sqlite_skipped ? __('Backup Incomplete', 'rms-backup') : __('Backup Completed', 'rms-backup'), $summary_msg); }
    }

    /**
     * Starts the full synchronous backup process (used by WP-Cron, WP-CLI, and Pre-Update hook).
     * 
     * @return array Summary of the backup results including database status, SQLite stores, file status, incremental metadata, and created archive parts.
     * @throws \RuntimeException If neither database, SQLite, nor file backup is enabled, or if backup creation fails.
     */
    public function start_backup(?string $parent_restore_job_id = null) {
        if (function_exists('set_time_limit')) { @set_time_limit(0); } // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A backup or restore step started by an administrator may run longer than max_execution_time; WordPress has no API for this.
        if (function_exists('ignore_user_abort')) { @ignore_user_abort(true); }

        $backup_db = !empty($this->settings['backup_db']);
        $backup_sqlite = !empty($this->settings['backup_sqlite']);
        $backup_files = !empty($this->settings['backup_files']);
        $incremental_files = !empty($this->settings['incremental_files']);
        $incremental_since = (int) ($this->settings['incremental_since'] ?? 0);

        if (!$backup_db && !$backup_sqlite && !$backup_files) {
            throw new \RuntimeException(__('Nothing to backup: Database, SQLite, and Files backups are all disabled in settings.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $this->is_encryption_enabled();
        self::verify_disk_space();
        self::verify_storage_security($this->settings);
        if (null !== $parent_restore_job_id) {
            if (strpos($parent_restore_job_id, 'restore_') !== 0 || !is_array(self::$active_lock) || self::$active_lock['job_id'] !== $parent_restore_job_id) {
                throw new \RuntimeException('Safety snapshot requires the current process restore lease.');
            }
            $this->safety_snapshot = true;
        } else {
            self::acquire_lock($this->backup_id);
        }

        $owns_directory = false;

        $results = [
            'id' => $this->backup_id,
            'db' => false,
            'sqlite_stores' => [],
            'sqlite_skipped' => [],
            'partial' => false,
            'files' => false,
            'incremental' => $incremental_files,
            'changed_files_count' => 0,
            'deleted_files_count' => 0,
            'parts' => [],
            'remote' => [],
        ];

        $sql_file = $this->temp_dir . '/database.sql';
        $inc_manifest_file = $this->temp_dir . '/incremental-manifest.json';

        try {
            $this->reserve_backup_directory();
            $owns_directory = true;
            $sql_file = $this->temp_dir . '/database.sql';
            $inc_manifest_file = $this->temp_dir . '/incremental-manifest.json';
            Logger::info(sprintf('Starting synchronous backup %s...', $this->backup_id));
            // 1. Database Backup
            if ($backup_db) {
                $db_exporter = new DB_Exporter(
                    $sql_file,
                    (int) ($this->settings['db_chunk_size'] ?? 500),
                    !empty($this->settings['only_wp_tables'])
                );
                $results['db'] = $db_exporter->export();
                if (!$results['db']) {
                    throw new \RuntimeException(__('Database export failed.', 'rms-backup'));
                }
            }

            // 2. SQLite Online Hot Snapshots
            $sqlite_manager = new SQLite_Manager();
            $excluded_live_sqlite = $sqlite_manager->get_excluded_live_paths();
            $sqlite_files = [];

            if ($backup_sqlite) {
                $snap_res = $sqlite_manager->create_snapshots($this->temp_dir);
                $sqlite_files = $snap_res['files'] ?? [];
                $results['sqlite_stores'] = array_keys($snap_res['manifest']['stores'] ?? []);
                $results['sqlite_skipped'] = $snap_res['manifest']['skipped_stores'] ?? [];
                $results['partial'] = !empty($results['sqlite_skipped']);
                if ($this->safety_snapshot && $results['partial']) {
                    throw new \RuntimeException(__('Cannot proceed with an incomplete SQLite safety snapshot.', 'rms-backup'));
                }
                if (!$backup_db && !$backup_files && empty($results['sqlite_stores'])) {
                    throw new \RuntimeException(__('No active SQLite databases were discovered on this site for SQLite-only backup.', 'rms-backup'));
                }
            }

            // 3. Archiving & Splitting (DB, SQLite Snapshots, and/or Files)
            $split_bytes = max(1, (int) ($this->settings['split_size'] ?? 100)) * 1024 * 1024;
            $archiver = new Archiver($this->temp_dir, $split_bytes);

            if ($results['db'] && file_exists($sql_file)) {
                $archiver->add_file($sql_file, 'database.sql');
            }

            foreach ($sqlite_files as $sf) {
                $archiver->add_file($sf, 'sqlite/' . basename($sf));
            }

            $inc_meta = [
                'incremental' => false,
                'base_backup_id' => '',
                'changed_files_count' => 0,
                'deleted_files_count' => 0,
            ];
            $index_to_save = null;

            if ($backup_files) {
                $scanner = new File_Scanner($this->settings['exclusions'] ?? '', $excluded_live_sqlite);
                if ($incremental_files) {
                    $inc_res = $scanner->get_incremental_files($incremental_since);
                    $files = $inc_res['changed_files'];
                    $index_to_save = $inc_res['full_index'];
                    $inc_meta = [
                        'incremental' => true,
                        'is_initial_baseline' => $inc_res['is_initial_baseline'],
                        'base_backup_id' => $inc_res['base_backup_id'],
                        'since_timestamp' => $incremental_since,
                        'changed_files_count' => count($inc_res['changed_files']),
                        'deleted_files_count' => count($inc_res['deleted_files']),
                        'deleted_files' => $inc_res['deleted_files'],
                        'total_scanned' => $inc_res['total_scanned'],
                    ];
                    $results['changed_files_count'] = $inc_meta['changed_files_count'];
                    $results['deleted_files_count'] = $inc_meta['deleted_files_count'];

                    Local_Paths::write_metadata_json($this->temp_dir, 'incremental-manifest.json', $inc_meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
                    $archiver->add_file($inc_manifest_file, 'incremental-manifest.json');
                } else {
                    $files = $scanner->get_files();
                    $index_to_save = $files;
                }

                foreach ($files as $file) {
                    if ($this->safety_snapshot) { Restore_Engine::keep_maintenance_alive(); }
                    $archiver->add_file($file['full_path'], $file['relative_path']);
                }
                $results['files'] = true;
            }

            // Finalize ZIP archives BEFORE deleting temporary database.sql and sqlite staging
            $results['parts'] = $archiver->close();
            $is_encrypted = false;

            if ($this->is_encryption_enabled()) {
                $passphrase = $this->get_encryption_passphrase();
                if (!$passphrase) {
                    throw new \RuntimeException(__('Encryption is enabled, but no passphrase was provided.', 'rms-backup'));
                }
                $results['parts'] = $this->encrypt_archive_parts($results['parts'], $passphrase);
                $is_encrypted = true;
                $results['encrypted'] = true;
            }

            $this->retain_completed_archive = true;

            if (file_exists($sql_file)) {
                @Local_Paths::delete_file($sql_file);
            }
            if (file_exists($inc_manifest_file)) {
                @Local_Paths::delete_file($inc_manifest_file);
            }
            if (is_dir($this->temp_dir . '/sqlite')) {
                self::delete_directory($this->temp_dir . '/sqlite');
            }

            if ($index_to_save !== null) {
                File_Scanner::save_incremental_index($this->backup_id, $index_to_save);
            }

            // 4. Remote Upload
            $results['remote'] = $this->upload_to_remote($results['parts']);

            // 5. Finalize manifest, rotation, logging & notifications
            $this->finalize_backup(
                $results['db'],
                $results['files'],
                $results['parts'],
                $results['remote'],
                $results['sqlite_stores'],
                $inc_meta,
                $is_encrypted,
                $results['sqlite_skipped'] ?? []
            );

            if (null === $parent_restore_job_id) { self::release_lock($this->backup_id); }
            return $results;
        } catch (\Throwable $e) {
            try {
                if ($owns_directory && file_exists($sql_file)) {
                    @Local_Paths::delete_file($sql_file);
                }
                if ($owns_directory && file_exists($inc_manifest_file)) {
                    @Local_Paths::delete_file($inc_manifest_file);
                }
                Logger::error(sprintf('Backup %s failed: %s', $this->backup_id, $e->getMessage()));
                Logger::notify(false, __('Backup Failed', 'rms-backup'), $e->getMessage());
                if ($owns_directory && !$this->retain_completed_archive) { self::delete_directory($this->temp_dir); }
            } catch (\Throwable $cleanup) {
                throw new \RuntimeException('Backup failure cleanup also failed.', 0, $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            } finally {
                if (null === $parent_restore_job_id) { self::release_lock($this->backup_id, $e); }
            }
            throw new \RuntimeException($e->getMessage(), (int) $e->getCode(), $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    /**
     * Uploads the backup parts to configured remote storage providers.
     * 
     * @param array $parts List of full paths to the archive parts.
     * @return array<string, bool> Summary of remote provider statuses.
     */
    private function upload_to_remote($parts) {
        $storage_manager = new Storage_Manager($this->settings);
        if (!$storage_manager->has_providers() || empty($parts)) {
            return [];
        }

        $provider_status = [];
        foreach ($storage_manager->get_provider_names() as $name) {
            $provider_status[$name] = true;
        }

        foreach ($parts as $part) {
            $part_results = $storage_manager->upload($part, $this->backup_id);
            foreach ($provider_status as $provider => $previous) {
                $provider_status[$provider] = $previous === true && is_array($part_results) && ($part_results[$provider] ?? false) === true;
            }
        }

        return $provider_status;
    }

    /**
     * Returns the site ID used to isolate backups across shared cloud destinations.
     *
     * @return string
     */
    public static function get_site_id(): string {
        return Storage_Manager::get_site_id();
    }

    /**
     * Rotates old backups based on the 'keep_backups' setting or explicit limit.
     * Deletes oldest backup directories locally and from remote storage safely.
     * Enforces site_id matching for remote deletions and skips remote rotation if cloud listing was truncated.
     *
     * @param bool     $dry_run Whether to simulate deletions without removing files.
     * @param int|null $limit   Optional backup retention limit override.
     * @return array{dry_run: bool, limit: int, local_deleted: array<string>, remote_deleted: array<string>, remote_skipped_other_site: array<string>, remote_skipped_truncated: bool}
     */
    public function rotate_backups(bool $dry_run = false, ?int $limit = null): array {
        // Finalization already owns the lease; standalone rotation must acquire it.
        $owns_lease = !is_array(self::$active_lock);
        $rotation_id = 'rotation_' . bin2hex(random_bytes(8));
        if ($owns_lease) { self::acquire_lock($rotation_id); }
        $primary_error = null;
        try {
            return $this->rotate_backups_locked($dry_run, $limit);
        } catch (\Throwable $error) {
            $primary_error = $error;
            throw $error;
        } finally {
            if ($owns_lease) { self::release_lock($rotation_id, $primary_error); }
        }
    }

    /** Parse dependency metadata without treating malformed flags as independent full backups. */
    private static function incremental_dependency(array $manifest): ?string {
        foreach (['incremental', 'is_initial_baseline'] as $field) {
            if (array_key_exists($field, $manifest) && !is_bool($manifest[$field])) { throw new \RuntimeException('Incremental dependency flags must be booleans.'); }
        }
        $base = array_key_exists('base_backup_id', $manifest) ? $manifest['base_backup_id'] : '';
        if (!is_string($base) || ($base !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $base))) { throw new \RuntimeException('Incremental dependency is invalid.'); }
        if (empty($manifest['incremental'])) {
            if ($base !== '') { throw new \RuntimeException('Non-incremental backup has an ambiguous base reference.'); }
            return null;
        }
        if ($base === '' && ($manifest['is_initial_baseline'] ?? false) !== true) { throw new \RuntimeException('Incremental retention dependency is unknown.'); }
        return $base === '' ? null : $base;
    }

    /** Retain ancestors of every selected restore point; ambiguous chains authorize no deletion. */
    private static function retained_dependencies(array $manifests, array $seeds): array {
        $protected = [];
        foreach ($seeds as $id) {
            $visiting = [];
            while (true) {
                if (isset($visiting[$id])) { throw new \RuntimeException('Incremental retention chain contains a cycle.'); }
                if (isset($protected[$id])) { break; }
                $manifest = $manifests[$id] ?? null;
                if (!is_array($manifest)) { throw new \RuntimeException('Incremental retention chain is incomplete.'); }
                $visiting[$id] = true; $protected[$id] = true;
                $base = self::incremental_dependency($manifest);
                if ($base === null) { break; }
                $id = $base;
            }
        }
        return $protected;
    }

    /** Order selected deletions by dependencies, not timestamps (imports may change IDs). */
    private static function dependency_deletion_order(array $manifests, array $ids): array {
        $incoming = array_fill_keys($ids, 0); $bases = [];
        foreach ($ids as $id) {
            $manifest = $manifests[$id] ?? null;
            if (!is_array($manifest)) { throw new \RuntimeException('Deletion dependency metadata is unavailable.'); }
            $base = self::incremental_dependency($manifest);
            if ($base === null) { continue; }
            if (array_key_exists($base, $incoming)) { $bases[$id] = $base; ++$incoming[$base]; }
        }
        $ready = []; foreach ($ids as $id) { if ($incoming[$id] === 0) { $ready[] = $id; } }
        $ordered = [];
        for ($head = 0; $head < count($ready); ++$head) {
            $id = $ready[$head]; $ordered[] = $id;
            if (isset($bases[$id]) && --$incoming[$bases[$id]] === 0) { $ready[] = $bases[$id]; }
        }
        if (count($ordered) !== count($ids)) { throw new \RuntimeException('Selected deletions contain an incremental dependency cycle.'); }
        return $ordered;
    }

    private function rotate_backups_locked(bool $dry_run, ?int $limit): array {
        if ($limit === null) {
            $limit = (int) ($this->settings['keep_backups'] ?? 5);
        }

        $results = [
            'dry_run' => $dry_run,
            'limit' => $limit,
            'local_deleted' => [],
            'local_failed' => [],
            'remote_deleted' => [],
            'remote_failed' => [],
            'remote_skipped_other_site' => [],
            'remote_skipped_truncated' => false,
            'local_skipped_chain' => false,
            'remote_skipped_chain' => false,
        ];

        if ($limit <= 0) {
            return $results;
        }

        // 1. Local rotation
        $all_dirs = glob(RMS_BACKUP_UPLOAD_DIR . '/*') ?: [];
        $dirs = array_filter($all_dirs, static function ($dir) {
            if (is_link($dir) || !is_dir($dir) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', basename($dir))) { return false; }
            if (file_exists($dir . '/job.json') || is_link($dir . '/manifest.json') || !is_file($dir . '/manifest.json')) { return false; }
            $manifest = Local_Paths::read_json($dir . '/manifest.json');
            return is_array($manifest) && ($manifest['id'] ?? null) === basename($dir);
        });
        usort($dirs, function ($a, $b) {
            return strcmp(basename($b), basename($a)); // Sort by date/ID descending
        });

        if (count($dirs) > $limit) {
            $to_delete_local = array_slice($dirs, $limit);
            try {
                $manifests = []; $seeds = array_map('basename', array_slice($dirs, 0, $limit));
                foreach ($dirs as $dir) { $manifests[basename($dir)] = Local_Paths::read_json($dir . '/manifest.json'); }
                foreach ($all_dirs as $dir) {
                    if (is_link($dir) || !is_dir($dir) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', basename($dir))) { continue; }
                    if (!file_exists($dir . '/job.json') && !is_link($dir . '/job.json')) {
                        if (!isset($manifests[basename($dir)])) { throw new \RuntimeException('Local archive dependency is unknown.'); }
                        continue;
                    }
                    $job = Local_Paths::read_json($dir . '/job.json');
                    if (!is_array($job['incremental_meta'] ?? null)) { throw new \RuntimeException('Pending backup dependency is unknown.'); }
                    $manifests[basename($dir)] = $job['incremental_meta']; $seeds[] = basename($dir);
                }
                $active_id = is_array(self::$active_lock) ? self::$active_lock['job_id'] : '';
                if (strpos($active_id, 'restore_') === 0) { $active_id = substr($active_id, 8); }
                if (isset($manifests[$active_id])) { $seeds[] = $active_id; }
                $protected = self::retained_dependencies($manifests, $seeds);
                $to_delete_local = array_filter($to_delete_local, static fn($dir) => !isset($protected[basename($dir)]));
                $candidates = []; foreach ($to_delete_local as $dir) { $candidates[basename($dir)] = $dir; }
                $to_delete_local = array_map(static fn($id) => $candidates[$id], self::dependency_deletion_order($manifests, array_keys($candidates)));
            } catch (\Throwable $error) {
                $to_delete_local = []; $results['local_skipped_chain'] = true;
                Logger::warn('Local rotation skipped: incremental dependencies could not be verified.');
            }
            foreach ($to_delete_local as $dir) {
                $old_id = basename($dir);
                $active_id = is_array(self::$active_lock) ? self::$active_lock['job_id'] : '';
                if ($active_id === $old_id || $active_id === 'restore_' . $old_id) { continue; }
                if ($dry_run) {
                    $results['local_deleted'][] = $old_id;
                } else {
                    if (!self::delete_directory($dir)) {
                        $results['local_failed'][] = $old_id;
                        Logger::warn(sprintf('Could not remove local backup %s.', $old_id));
                        break; // Do not remove remaining bases after a dependent deletion failed.
                    }
                    $results['local_deleted'][] = $old_id;
                    Logger::info(sprintf('Rotated out old local backup %s.', $old_id));
                }
            }
        }

        // 2. Remote rotation
        $storage_manager = new Storage_Manager($this->settings);
        if ($storage_manager->has_providers()) {
            $remote_backups = $storage_manager->list_remote_backups();
            if ($storage_manager->is_listing_truncated()) {
                Logger::warn('Remote rotation skipped: cloud listing was incomplete or truncated');
                $results['remote_skipped_truncated'] = true;
            } else {
                $current_site_id = self::get_site_id();
                $eligible_remote = [];
                $remote_manifests = [];
                $uncertain_remote = false;

                foreach ($remote_backups as $rem_id => $rem_info) {
                    if (!is_string($rem_id) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $rem_id)) { continue; }
                    $manifest = $storage_manager->get_retention_manifest($rem_id, $rem_info['providers'] ?? []);
                    if ($manifest === null && method_exists($storage_manager, 'retention_identity_is_unverified') && $storage_manager->retention_identity_is_unverified()) { $uncertain_remote = true; }
                    $manifest_site_id = (string) ($manifest['site_id'] ?? '');

                    // Isolation check: must explicitly match current site's site_id
                    if ($manifest_site_id === '' || $manifest_site_id !== $current_site_id) {
                        $results['remote_skipped_other_site'][] = $rem_id;
                        continue;
                    }

                    $eligible_remote[$rem_id] = $rem_info;
                    $remote_manifests[$rem_id] = $manifest;
                }

                if ($uncertain_remote) {
                    $eligible_remote = []; $results['remote_skipped_chain'] = true;
                    Logger::warn('Remote rotation skipped: an unverified archive may retain incremental dependencies.');
                }

                // Sort eligible remote backups descending by date/ID
                uksort($eligible_remote, function ($a, $b) {
                    return strcmp($b, $a);
                });

                if (count($eligible_remote) > $limit) {
                    $to_delete_remote = array_slice($eligible_remote, $limit, null, true);
                    try {
                        $protected = self::retained_dependencies($remote_manifests, array_slice(array_keys($eligible_remote), 0, $limit));
                        $to_delete_remote = array_diff_key($to_delete_remote, $protected);
                        $ordered = []; foreach (self::dependency_deletion_order($remote_manifests, array_keys($to_delete_remote)) as $id) { $ordered[$id] = $to_delete_remote[$id]; }
                        $to_delete_remote = $ordered;
                    } catch (\Throwable $error) {
                        $to_delete_remote = []; $results['remote_skipped_chain'] = true;
                        Logger::warn('Remote rotation skipped: incremental dependencies could not be verified.');
                    }
                    $remote_plans = [];
                    $fresh_listings = [];
                    foreach ($to_delete_remote as $rem_id => $rem_info) {
                        try {
                            $names = $rem_info['providers'] ?? [];
                            if (!is_array($names) || !$names) { throw new \RuntimeException('Remote retention providers are unknown.'); }
                            $plan = $storage_manager->authorize_backup_deletion($rem_id, $rem_info['parts'] ?? [], $remote_manifests[$rem_id], $names, [], $fresh_listings);
                            $remote_plans[$rem_id] = array_values(array_diff($names, $plan['absent']));
                        } catch (\Throwable $error) {
                            $results['remote_failed'][] = $rem_id;
                            $to_delete_remote = [];
                            Logger::warn('Remote rotation stopped: selected archive identity could not be verified.');
                            break;
                        }
                    }
                    foreach ($to_delete_remote as $rem_id => $rem_info) {
                        $part_names = $rem_info['parts'] ?? [];
                        if ($dry_run) {
                            $results['remote_deleted'][] = $rem_id;
                        } else {
                            $names = $remote_plans[$rem_id];
                            $deleted = $names ? $storage_manager->delete_backup($rem_id, $part_names, $names) : [];
                            if ($names && (!is_array($deleted) || !$deleted || in_array(false, $deleted, true))) {
                                $results['remote_failed'][] = $rem_id;
                                Logger::warn(sprintf('Remote backup %s deletion was not confirmed by all providers.', $rem_id));
                                break; // Retain remaining ancestors after a partial provider failure.
                            }
                            $results['remote_deleted'][] = $rem_id;
                            Logger::info(sprintf('Rotated out old remote backup %s.', $rem_id));
                        }
                    }
                }
            }
        }

        return $results;
    }

    /** A selected archive cannot be removed while any known restore point needs it. */
    private static function assert_delete_dependencies(string $id, Storage_Manager $storage): void {
        // The target's outgoing edge is irrelevant: reaching it already proves a dependency.
        $manifests = [$id => []];
        $paths = glob(RMS_BACKUP_UPLOAD_DIR . '/*');
        if (!is_array($paths)) { throw new \RuntimeException('Cannot inspect local backup dependencies.', 409); }
        foreach ($paths as $path) {
            $other = basename($path);
            if ($other === $id || is_link($path) || !is_dir($path) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $other)) { continue; }
            if (file_exists($path . '/job.json') || is_link($path . '/job.json')) {
                $job = Local_Paths::read_json($path . '/job.json');
                $manifest = $job['incremental_meta'] ?? null;
            } else {
                $manifest = Local_Paths::read_json($path . '/manifest.json');
                if (($manifest['id'] ?? null) !== $other) { $manifest = null; }
            }
            if (!is_array($manifest)) { throw new \RuntimeException('Cannot verify local incremental dependencies; archive retained.', 409); }
            $manifests[$other] = $manifest;
        }
        if ($storage->has_providers()) {
            $remote = $storage->list_remote_backups();
            if (!is_array($remote) || $storage->is_listing_truncated()) { throw new \RuntimeException('Cannot verify complete remote dependencies; archive retained.', 409); }
            foreach ($remote as $other => $info) {
                if ($other === $id) { continue; }
                if (!is_string($other) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $other)) { throw new \RuntimeException('Invalid remote dependency inventory; archive retained.', 409); }
                $manifest = $storage->get_retention_manifest($other, $info['providers'] ?? []);
                if ($manifest === null) {
                    if ($storage->retention_identity_is_unverified()) { throw new \RuntimeException('Cannot verify remote incremental dependencies; archive retained.', 409); }
                    continue; // Positively identified foreign-site backup.
                }
                if (isset($manifests[$other])) {
                    foreach (['incremental'=>false, 'base_backup_id'=>'', 'is_initial_baseline'=>false] as $field=>$default) {
                        if (($manifests[$other][$field] ?? $default) !== ($manifest[$field] ?? $default)) { throw new \RuntimeException('Conflicting incremental dependency metadata; archive retained.', 409); }
                    }
                }
                $manifests[$other] = $manifest;
            }
        }
        try { $protected = self::retained_dependencies($manifests, array_values(array_diff(array_keys($manifests), [$id]))); }
        catch (\Throwable $error) { throw new \RuntimeException('Cannot verify incremental dependency chain; archive retained.', 409, $error); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        if (isset($protected[$id])) { throw new \RuntimeException('Backup is required by another restore point or pending job. Delete dependent restore points first.', 409); }
    }

    /** Manual deletion shared by UI/CLI; never use an arbitrary caller path. */
    public static function delete_backup(string $id): void {
        if (!preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $id)) {
            throw new \InvalidArgumentException('Invalid Backup ID format.', 400);
        }
        $lease = 'delete_' . bin2hex(random_bytes(8));
        try { self::acquire_lock($lease); }
        catch (\Throwable $e) { throw new \RuntimeException('Backup storage is busy.', 409, $e); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        $primary_error = null;
        try {
            $path = Local_Paths::resolve(RMS_BACKUP_UPLOAD_DIR, $id);
            if (!is_dir($path)) { throw new \RuntimeException('Backup not found.', 404); }
            if (file_exists($path . '/job.json') || is_link($path . '/job.json')) { throw new \RuntimeException('Cannot delete an unfinished backup job.', 409); }
            $parts = array_map('basename', Restore_Engine::get_backup_parts($path));
            $manifest = Local_Paths::read_json($path . '/manifest.json');
            if (file_exists($path . '/manifest.json') && (!$manifest || ($manifest['id'] ?? null) !== $id)) {
                throw new \RuntimeException('Invalid backup manifest; local data retained.', 409);
            }
            // Missing local parts may still exist remotely: retain the complete declared inventory.
            foreach (['parts', 'part_sha256'] as $field) {
                if (array_key_exists($field, $manifest ?? []) && !is_array($manifest[$field])) {
                    throw new \RuntimeException('Invalid archive inventory; local data retained.', 409);
                }
            }
            $parts = array_values(array_unique(array_merge($parts, $manifest['parts'] ?? [], array_keys($manifest['part_sha256'] ?? [])), SORT_REGULAR));
            if (!$parts) { throw new \RuntimeException('No recognized archive parts; local data retained.', 409); }
            foreach ($parts as $part) {
                if (!is_string($part) || !preg_match('/^backup_part\d+\.zip(\.enc)?$/D', $part)) {
                    throw new \RuntimeException('Invalid archive inventory; local data retained.', 409);
                }
            }
            $storage = new Storage_Manager();
            self::assert_delete_dependencies($id, $storage);
            if ($storage->has_providers()) {
                $providers = $storage->get_provider_names();
                $generation = hash('sha256', json_encode([$id, $parts, $manifest, $storage->deletion_scope_fingerprint()], JSON_THROW_ON_ERROR));
                $progress = Local_Paths::read_json($path . '/delete-progress.json') ?? [];
                $confirmed = ($progress['generation'] ?? null) === $generation && is_array($progress['confirmed'] ?? null) ? $progress['confirmed'] : [];
                $confirmed = array_values(array_filter($confirmed, 'is_string'));
                $authorized = ($progress['generation'] ?? null) === $generation && is_array($progress['authorized'] ?? null) ? array_values(array_filter($progress['authorized'], 'is_string')) : [];
                $pending = array_values(array_diff($providers, $confirmed));
                $plan = $storage->authorize_backup_deletion($id, $parts, $manifest ?? [], $pending, $authorized);
                $authorized = $plan['authorized'];
                $confirmed = array_values(array_unique(array_merge($confirmed, $plan['absent'])));
                $pending = array_values(array_diff($providers, $confirmed));
                Local_Paths::write_json($path, 'delete-progress.json', ['generation'=>$generation, 'confirmed'=>$confirmed, 'authorized'=>$authorized]);
                $results = $pending ? $storage->delete_backup($id, $parts, $pending) : [];
                foreach ($pending as $provider) {
                    if (($results[$provider] ?? null) === true) { $confirmed[] = $provider; }
                }
                Local_Paths::write_json($path, 'delete-progress.json', ['generation' => $generation, 'confirmed' => array_values(array_unique($confirmed)), 'authorized'=>$authorized]);
                if (!$providers || array_diff($providers, $confirmed)) {
                    throw new \RuntimeException('Remote deletion incomplete; local archive retained.', 502);
                }
            }
            if (!self::delete_directory($path)) { throw new \RuntimeException('Cannot completely delete local backup.', 500); }
            Logger::info(sprintf('Deleted backup %s.', $id));
        } catch (\Throwable $error) {
            $primary_error = $error;
            throw $error;
        } finally { self::release_lock($lease, $primary_error); }
    }

    /**
     * Safely deletes a backup directory and all files inside it.
     *
     * @param string $dir Directory path to remove.
     * @return bool
     */
    public static function delete_directory($dir) {
        if (is_link($dir) || !file_exists($dir) || !is_dir($dir)) {
            return false;
        }

        $items = array_diff(scandir($dir) ?: [], ['.', '..']);
        foreach ($items as $item) {
            $item_path = $dir . '/' . $item;
            if (is_dir($item_path) && !is_link($item_path)) {
                self::delete_directory($item_path);
            } else {
                @Local_Paths::delete_file($item_path);
            }
        }
        return @Local_Paths::remove_empty_directory($dir);
    }
}
