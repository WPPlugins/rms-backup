<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-runtime-locks.php';
require_once __DIR__ . '/class-local-paths.php';
require_once __DIR__ . '/class-site-paths.php';
require_once __DIR__ . '/class-storage-locator.php';
require_once __DIR__ . '/class-serialized-rewriter.php';
require_once __DIR__ . '/class-sql-session.php';
require_once __DIR__ . '/class-database-scope.php';

/**
 * Class Restore_Engine
 *
 * Restores a backup (MySQL database, SQLite stores, and/or files) from local or remote multi-part ZIP archives.
 * Includes automatic cloud pull, SHA-256 archive verification, atomic SQLite swap, and serialized-safe Search & Replace.
 */
class Restore_Engine {
    /** @var int|null Last maintenance refresh while this process holds maintenance. */
    private static $heartbeat_at = null;

    /** @var string Backup ID to restore */
    private $backup_id;

    /** @var string Path to the backup directory */
    private $backup_dir;

    /** @var array Additional runtime options (e.g. passphrase) */
    private $options;

    /**
     * Restore_Engine constructor.
     *
     * @param string $backup_id Backup directory ID.
     * @param array  $options   Optional runtime options.
     */
    public function __construct($backup_id, array $options = []) {
        $this->backup_id = sanitize_text_field($backup_id);
        $this->backup_dir = RMS_BACKUP_UPLOAD_DIR . '/' . $this->backup_id;
        $this->options = $options;
    }

    /** Empty form/CLI input means use the next source, without changing key bytes. */
    private static function resolve_passphrase(...$values): ?string {
        foreach ($values as $value) {
            if ($value === null || $value === '') { continue; }
            if (!is_string($value)) { throw new \InvalidArgumentException('Invalid passphrase value.'); }
            return $value;
        }
        return Archive_Crypto::get_passphrase();
    }

    /**
     * Performs a comprehensive read-only integrity verification of a backup archive.
     *
     * @param bool $deep Whether to inspect internal SQL dumps and run SQLite PRAGMA quick_check.
     * @return array{
     *     status: 'valid'|'corrupted'|'incomplete',
     *     backup_id: string,
     *     parts_count: int,
     *     checks: array<string, array{status: 'pass'|'fail'|'skip', message: string}>,
     *     errors: array<string>,
     *     warnings: array<string>
     * }
     */
    public function verify($deep = true) {
        $result = [
            'status' => 'valid',
            'backup_id' => $this->backup_id,
            'parts_count' => 0,
            'checks' => [],
            'errors' => [],
            'warnings' => [],
        ];

        if (!class_exists('\\ZipArchive')) {
            $result['status'] = 'corrupted';
            $result['errors'][] = __('PHP ZipArchive extension is required.', 'rms-backup');
            $result['checks']['zip_extension'] = ['status' => 'fail', 'message' => __('ZipArchive extension missing', 'rms-backup')];
            return $result;
        }

        if (!preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/', $this->backup_id)) {
            $result['status'] = 'corrupted';
            $result['errors'][] = __('Invalid Backup ID format.', 'rms-backup');
            $result['checks']['backup_id'] = ['status' => 'fail', 'message' => __('Invalid Backup ID format', 'rms-backup')];
            return $result;
        }

        if (is_link($this->backup_dir) || !file_exists($this->backup_dir) || !is_dir($this->backup_dir)) {
            $result['status'] = 'incomplete';
            $result['errors'][] = __('Backup directory not found.', 'rms-backup');
            $result['checks']['directory'] = ['status' => 'fail', 'message' => __('Backup directory does not exist on disk', 'rms-backup')];
            return $result;
        }

        // 1. Manifest verification
        $manifest_file = $this->backup_dir . '/manifest.json';
        $manifest = [];
        if (!file_exists($manifest_file) && !is_link($manifest_file)) {
            $result['warnings'][] = __('manifest.json is missing in backup directory.', 'rms-backup');
            $result['checks']['manifest'] = ['status' => 'skip', 'message' => __('manifest.json missing (legacy or manually copied backup)', 'rms-backup')];
        } else {
            $manifest = Local_Paths::read_json($manifest_file);
            if (!is_array($manifest)) {
                $result['errors'][] = __('manifest.json is corrupt or contains invalid JSON.', 'rms-backup');
                $result['checks']['manifest'] = ['status' => 'fail', 'message' => __('Corrupt JSON in manifest.json', 'rms-backup')];
            } else {
                try { self::validate_manifest($manifest, $this->backup_id); }
                catch (\RuntimeException $error) {
                    $result['status'] = 'corrupted';
                    $result['errors'][] = $error->getMessage();
                    $result['checks']['manifest'] = ['status' => 'fail', 'message' => $error->getMessage()];
                    return $result;
                }
                $result['checks']['manifest'] = ['status' => 'pass', 'message' => __('Manifest valid and well-formed', 'rms-backup')];
            }
        }

        // 2. Discover local parts
        self::mark_sqlite_completeness($result, is_array($manifest) ? $manifest : []);
        $parts = self::get_backup_parts($this->backup_dir);
        $result['parts_count'] = count($parts);
        $manifest = is_array($manifest) ? $manifest : [];
        $declared_parts = $manifest['parts'] ?? [];
        if (!$declared_parts && !empty($manifest['part_sha256'])) { $declared_parts = array_keys($manifest['part_sha256']); }
        if ($declared_parts) {
            $present = array_map('basename', $parts);
            $missing = array_diff($declared_parts, $present);
            $unlisted = array_diff($present, $declared_parts);
            if ($missing || $unlisted) {
                $result['status'] = $unlisted ? 'corrupted' : 'incomplete';
                $message = $unlisted ? __('Archive directory contains parts not listed in the manifest.', 'rms-backup') : __('One or more manifest archive parts are missing locally. Verification does not download remote parts.', 'rms-backup');
                $result['errors'][] = $message;
                $result['checks']['parts_present'] = ['status' => 'fail', 'message' => $message];
                return $result;
            }
        }

        if (empty($parts)) {
            $result['status'] = 'incomplete';
            $result['errors'][] = __('No archive parts found in backup directory.', 'rms-backup');
            $result['checks']['parts_present'] = ['status' => 'fail', 'message' => __('No archive parts on disk', 'rms-backup')];
            return $result;
        }

        $result['checks']['parts_present'] = ['status' => 'pass', 'message' => sprintf(/* translators: Number of archive parts. */ __('%d archive parts detected', 'rms-backup'), count($parts))];

        $has_encrypted_parts = false;
        foreach ($parts as $p) {
            if (Archive_Crypto::is_encrypted_file($p)) {
                $has_encrypted_parts = true;
                break;
            }
        }

        $passphrase = self::resolve_passphrase($this->options['passphrase'] ?? null);

        if ($has_encrypted_parts && ($passphrase === null || $passphrase === '')) {
            $result['status'] = 'corrupted';
            $result['errors'][] = __('Archive parts are encrypted. Decryption passphrase is required to verify contents.', 'rms-backup');
            $result['checks']['archive_integrity'] = [
                'status' => 'fail',
                'message' => __('Archive is encrypted. Provide passphrase via --passphrase to verify.', 'rms-backup'),
            ];
            return $result;
        }

        // 3. Structural ZIP integrity & Checksums
        $all_zips_ok = true;
        $checksums_ok = true;
        $manifest_checksums = !empty($manifest['part_sha256']) && is_array($manifest['part_sha256']) ? $manifest['part_sha256'] : [];

        $discovered_sql = false;
        $discovered_sql_valid = true;
        $sqlite_files = [];
        $temp_zips = [];
        $cleanup_failures = [];
        $sqlite_verification_skipped = false;
        $layout_files = []; $layout_directories = []; $layout_deletions = [];

        try {
        foreach ($parts as $part_path) {
            $base_name = basename($part_path);

            // Checksum verification on physical file on disk
            if (!empty($manifest_checksums[$base_name])) {
                $actual_sha = hash_file('sha256', $part_path);
                if (!hash_equals(strtolower($manifest_checksums[$base_name]), (string) $actual_sha)) {
                    $checksums_ok = false;
                    $result['errors'][] = sprintf(/* translators: 1: archive filename; 2: expected hash; 3: actual hash. */ __('Checksum mismatch for %1$s (expected %2$s, got %3$s).', 'rms-backup'), $base_name, $manifest_checksums[$base_name], $actual_sha);
                }
            }

            $zip_path = $part_path;
            if (Archive_Crypto::is_encrypted_file($part_path)) {
                $tmp_zip = Local_Paths::private_temporary_file('wpbp_v_zip_');
                try {
                    if (!is_string($tmp_zip)) { throw new \RuntimeException('Cannot allocate archive verification output.'); }
                    $temp_zips[] = $tmp_zip;
                    Archive_Crypto::decrypt_file($part_path, $tmp_zip, (string) $passphrase);
                    $zip_path = $tmp_zip;
                } catch (\Throwable $e) {
                    $all_zips_ok = false;
                    $result['errors'][] = sprintf(/* translators: 1: archive filename; 2: error message. */ __('Failed to decrypt archive part %1$s: %2$s', 'rms-backup'), $base_name, $e->getMessage());
                    continue;
                }
            }

            // Zip structural integrity
            $zip = new \ZipArchive();
            $res = $zip->open($zip_path, \ZipArchive::CHECKCONS);
            if ($res !== true) {
                $all_zips_ok = false;
                $result['errors'][] = sprintf(/* translators: 1: archive filename; 2: ZIP error code. */ __('ZIP archive %1$s failed integrity check (error code: %2$d).', 'rms-backup'), $base_name, $res);
                continue;
            }

            // Deep inspect contents if requested
            try {
            try { self::verify_part_layout($zip, $layout_files, $layout_directories, $layout_deletions); }
            catch (\Throwable $layout_error) {
                if ($deep && $zip->locateName('database.sql') !== false) { $discovered_sql = true; $discovered_sql_valid = false; }
                throw $layout_error;
            }
            // Portable omission metadata is authoritative even without an external root manifest.
            if ($zip->locateName('sqlite/sqlite-manifest.json') !== false) {
                $sqlite_manifest = Local_Paths::read_zip_json($zip, 'sqlite/sqlite-manifest.json');
                if (is_array($sqlite_manifest)) { self::mark_sqlite_completeness($result, $sqlite_manifest); }
            }
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $entry_name = $zip->getNameIndex($i);
                    if ($entry_name === false) { throw new \RuntimeException('Cannot enumerate archive entries for verification.'); }
                    if (!$deep) { continue; }

                    // Check database.sql
                    if ($entry_name === 'database.sql') {
                        $discovered_sql = true;
                        try {
                            if (!self::verify_sql_entry($zip)) {
                                $discovered_sql_valid = false;
                                $result['errors'][] = __('database.sql does not contain recognizable SQL headers.', 'rms-backup');
                            }
                        } catch (\Throwable $error) { $discovered_sql_valid = false; throw $error; }
                    }

                    // Check SQLite files
                    if (preg_match('/^sqlite\/[^\/]+\.(sqlite3?|db)$/i', $entry_name)) {
                        $sqlite_files[] = [
                            'zip' => $zip_path,
                            'entry' => $entry_name,
                        ];
                        if (!class_exists('\\SQLite3')) { self::verify_archive_entry($zip, $entry_name); }
                    } elseif ($entry_name !== 'database.sql') {
                        self::verify_archive_entry($zip, $entry_name);
                    }
                }

            } catch (\Throwable $error) {
                $all_zips_ok = false;
                $result['errors'][] = sprintf(/* translators: 1: archive filename; 2: verification error. */ __('Cannot inspect archive part %1$s: %2$s', 'rms-backup'), $base_name, $error->getMessage());
            } finally {
                if (!$zip->close()) {
                    $all_zips_ok = false;
                    $result['errors'][] = __('Cannot close archive after verification.', 'rms-backup');
                }
            }
        }

        $result['checks']['archive_integrity'] = [
            'status' => $all_zips_ok ? 'pass' : 'fail',
            'message' => $all_zips_ok ? ($deep ? __('Archive structure, paths, incremental metadata and ordinary file size/CRC verified.', 'rms-backup') : __('Archive structure, paths and incremental metadata verified; full entry CRC checks were skipped.', 'rms-backup')) : __('One or more archive parts failed integrity check', 'rms-backup'),
        ];

        if (!empty($manifest_checksums)) {
            $result['checks']['checksums'] = [
                'status' => $checksums_ok ? 'pass' : 'fail',
                'message' => $checksums_ok ? __('All archive parts match manifest SHA-256 checksums', 'rms-backup') : __('Archive checksum verification failed', 'rms-backup'),
            ];
        } else {
            $result['checks']['checksums'] = ['status' => 'skip', 'message' => __('No SHA-256 inventory is available; checksum verification was not performed.', 'rms-backup')];
            $result['warnings'][] = __('Backup has no SHA-256 inventory. Structural inspection does not confirm the original bytes.', 'rms-backup');
        }

        if ($deep) {
            // Check database.sql
            if ($discovered_sql) {
                $result['checks']['database_dump'] = [
                    'status' => $discovered_sql_valid ? 'pass' : 'fail',
                    'message' => $discovered_sql_valid ? __('SQL header, complete size and ZIP CRC verified; SQL execution is not validated.', 'rms-backup') : __('SQL dump could not be verified: invalid archive layout, headers or contents.', 'rms-backup'),
                ];
            } else {
                $result['checks']['database_dump'] = [
                    'status' => 'skip',
                    'message' => __('No database.sql present in backup archive', 'rms-backup'),
                ];
            }

            // Check SQLite files
            if (!empty($sqlite_files)) {
                $sqlite_ok = true;
                $sqlite_details = [];

                $sqlite_available = class_exists('\\SQLite3');
                if ($sqlite_available) {
                    foreach ($sqlite_files as $sq_info) {
                        $temp_file = Local_Paths::private_temporary_file('wpbp_v_');
                        $z = null; $zip_open = false; $db = null;
                        try {
                            if (!is_string($temp_file)) { throw new \RuntimeException('Cannot create SQLite verification output.'); }
                            $z = new \ZipArchive();
                            if ($z->open($sq_info['zip']) !== true) { throw new \RuntimeException('Cannot reopen archive for SQLite verification.'); }
                            $zip_open = true;
                            Local_Paths::write_entry($z, $sq_info['entry'], dirname($temp_file), basename($temp_file), 0600);
                            $closed = $z->close(); $zip_open = false;
                            if (!$closed) { throw new \RuntimeException('Cannot close SQLite verification archive.'); }

                            $db = new \SQLite3($temp_file, SQLITE3_OPEN_READONLY);
                            $check = @$db->querySingle('PRAGMA quick_check(1);');
                            $closed = $db->close(); $db = null;
                            if (!$closed) { throw new \RuntimeException('Cannot close SQLite verification database.'); }

                            if ($check === 'ok') {
                                $sqlite_details[] = basename($sq_info['entry']) . ': OK';
                            } else {
                                $sqlite_ok = false;
                                $result['errors'][] = sprintf(/* translators: 1: SQLite entry; 2: integrity diagnostic. */ __('SQLite store %1$s failed quick_check: %2$s', 'rms-backup'), basename($sq_info['entry']), (string) $check);
                                $sqlite_details[] = basename($sq_info['entry']) . ': FAILED (' . $check . ')';
                            }
                        } catch (\Throwable $e) {
                            $sqlite_ok = false;
                            $result['errors'][] = sprintf(/* translators: 1: SQLite entry; 2: error message. */ __('Error checking SQLite store %1$s: %2$s', 'rms-backup'), basename($sq_info['entry']), $e->getMessage());
                        } finally {
                            // Each cleanup is independent: one refusing close must not bypass the next.
                            foreach ([$db instanceof \SQLite3 ? $db : null, $zip_open ? $z : null] as $resource) {
                                if ($resource === null) { continue; }
                                try {
                                    if (!$resource->close()) { throw new \RuntimeException('Verification handle close failed.'); }
                                } catch (\Throwable $cleanup_error) {
                                    $sqlite_ok = false;
                                    $result['errors'][] = __('Cannot close a SQLite verification handle.', 'rms-backup');
                                }
                            }
                            self::cleanup_verification_file($temp_file, $cleanup_failures);
                        }
                    }
                } else {
                    $sqlite_verification_skipped = true;
                    $result['warnings'][] = __('SQLite3 PHP extension not available for PRAGMA quick_check.', 'rms-backup');
                }

                $result['checks']['sqlite_stores'] = [
                    'status' => !$sqlite_available ? 'skip' : ($sqlite_ok ? 'pass' : 'fail'),
                    'message' => !$sqlite_available
                        ? __('SQLite contents were not checked because the SQLite3 PHP extension is unavailable.', 'rms-backup')
                        : ($sqlite_ok
                        ? sprintf(/* translators: 1: number of databases; 2: list of database results. */ __('%1$d SQLite database(s) verified via PRAGMA quick_check (%2$s)', 'rms-backup'), count($sqlite_files), implode(', ', $sqlite_details))
                        : __('One or more SQLite databases failed integrity verification', 'rms-backup')),
                ];
            } else {
                $result['checks']['sqlite_stores'] = [
                    'status' => 'skip',
                    'message' => __('No SQLite stores present in backup archive', 'rms-backup'),
                ];
            }
        }

        } finally {
            foreach ($temp_zips as $tz) {
                self::cleanup_verification_file($tz, $cleanup_failures);
            }
        }
        if (!empty($result['errors'])) { $result['status'] = 'corrupted'; }
        elseif ($sqlite_verification_skipped && $result['status'] === 'valid') { $result['status'] = 'incomplete'; }
        if ($cleanup_failures) {
            // A cleanup failure does not mean the source archive bytes are corrupt.
            if ($result['status'] === 'valid') { $result['status'] = 'incomplete'; }
            $result['checks']['temporary_cleanup'] = ['status' => 'fail', 'message' => __('Temporary verification data could not be removed. Check the server temporary directory.', 'rms-backup')];
            $result['errors'][] = sprintf(/* translators: Temporary file basenames, without server directory paths. */ __('Verification temporary files retained: %s', 'rms-backup'), implode(', ', array_unique($cleanup_failures)));
        }
        return $result;
    }

    /** Internal shared shape/coverage preflight for verify, restore and remote pull. */
    public static function validate_manifest(array $manifest, string $backup_id): void {
        if ($manifest !== [] && array_keys($manifest) === range(0, count($manifest) - 1)) { throw new \RuntimeException('Backup manifest must be a metadata object.'); }
        if (array_key_exists('id', $manifest) && $manifest['id'] !== $backup_id) { throw new \RuntimeException('Backup manifest belongs to another backup.'); }
        foreach (['parts', 'part_sha256'] as $key) {
            if (array_key_exists($key, $manifest) && !is_array($manifest[$key])) { throw new \RuntimeException('Invalid archive inventory in backup manifest.'); }
        }
        $seen = [];
        foreach ($manifest['parts'] ?? [] as $name) {
            if (!is_string($name) || !preg_match('/^backup_part\d+\.zip(\.enc)?$/D', $name) || isset($seen[$name])) { throw new \RuntimeException('Invalid or duplicate archive part in manifest.'); }
            $seen[$name] = true;
        }
        foreach ($manifest['part_sha256'] ?? [] as $name => $hash) {
            if (!is_string($name) || !preg_match('/^backup_part\d+\.zip(\.enc)?$/D', $name) || !is_string($hash) || !preg_match('/^[a-f0-9]{64}$/iD', $hash)) { throw new \RuntimeException('Invalid archive checksum in manifest.'); }
        }
        if ($seen && !empty($manifest['part_sha256'])) {
            $hash_names = array_keys($manifest['part_sha256']);
            if (array_diff(array_keys($seen), $hash_names) || array_diff($hash_names, array_keys($seen))) {
                throw new \RuntimeException('Archive parts and SHA-256 inventory do not cover the same files.');
            }
        }
    }

    /** Try every owned temporary output; report failures without masking the original error. */
    private static function cleanup_verification_file($path, array &$failures): void {
        if (!is_string($path)) { return; }
        clearstatcache(true, $path);
        if (!file_exists($path) && !is_link($path)) { return; }
        try {
            if (@Local_Paths::delete_file($path)) { return; }
        } catch (\Throwable $error) {
            // Continue cleaning other outputs, without returning a false success.
        }
        $failures[] = basename($path);
    }

    /** Read a full SQL ZIP member in bounded chunks; this does not parse or execute SQL. */
    private static function verify_sql_entry(\ZipArchive $zip): bool {
        $header = self::verify_archive_entry($zip, 'database.sql', true);
        foreach (['CREATE TABLE', 'INSERT INTO', 'WordPress', 'MySQL'] as $marker) {
            if (strpos($header, $marker) !== false) { return true; }
        }
        return false;
    }

    /** Read each member in bounded chunks; never extract ordinary verification files. */
    private static function verify_archive_entry(\ZipArchive $zip, string $name, bool $retain_header = false): string {
        $stat = $zip->statName($name);
        if (!is_array($stat) || !isset($stat['size'], $stat['crc']) || !is_int($stat['size']) || $stat['size'] < 0 || !is_int($stat['crc'])) { throw new \RuntimeException('Missing archive entry size or checksum.'); }
        if (substr($name, -1) === '/' || substr($name, -1) === '\\') {
            if ($stat['size'] !== 0 || ($stat['crc'] & 0xffffffff) !== 0) { throw new \RuntimeException('Archive directory entry contains unexpected data.'); }
            return '';
        }
        $stream = $zip->getStream($name);
        if (!$stream) { throw new \RuntimeException('Cannot open archive verification stream.'); }
        $header = ''; $bytes = 0; $hash = hash_init('crc32b'); $primary = null;
        try {
            while (!feof($stream)) {
                $chunk = @fread($stream, 65536); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Reads archive data in 64 KB chunks from a stream; archives can exceed available memory and WP_Filesystem has no streaming API.
                if ($chunk === false || ($chunk === '' && !feof($stream))) { throw new \RuntimeException('Cannot read complete archive verification stream.'); }
                $bytes += strlen($chunk);
                if ($bytes > $stat['size']) { throw new \RuntimeException('Archive verification stream exceeds declared size.'); }
                if ($retain_header && strlen($header) < 2048) { $header .= substr($chunk, 0, 2048 - strlen($header)); }
                hash_update($hash, $chunk);
            }
            if ($bytes !== (int) $stat['size'] || hash_final($hash) !== sprintf('%08x', $stat['crc'])) {
                throw new \RuntimeException('Archive entry size or ZIP CRC mismatch.');
            }
            $closed = fclose($stream); $stream = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Reads archive data in 64 KB chunks from a stream; archives can exceed available memory and WP_Filesystem has no streaming API.
            if (!$closed) { throw new \RuntimeException('Cannot close archive verification stream.'); }
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::close_restore_stream($stream, $primary); }
        return $header;
    }

    /**
     * Discovers all backup archive parts (.zip and .zip.enc) in a directory.
     *
     * @param string $dir
     * @return array
     */
    public static function get_backup_parts(string $dir): array {
        $parts = array_values(array_filter(glob($dir . '/*') ?: [], function($f) {
            return !is_link($f) && is_file($f) && (substr($f, -4) === '.zip' || substr($f, -8) === '.zip.enc');
        }));
        natsort($parts);
        return array_values($parts);
    }

    /**
     * Preserve incompleteness from both catalog and portable SQLite metadata.
     */
    private static function mark_sqlite_completeness(array &$result, array $manifest): void {
        $skipped = $manifest['sqlite_skipped'] ?? $manifest['skipped_stores'] ?? [];
        if (empty($manifest['partial']) && empty($skipped)) { return; }
        $result['status'] = 'incomplete';
        $result['partial'] = true;
        $result['sqlite_skipped'] = array_merge($result['sqlite_skipped'] ?? [], is_array($skipped) ? $skipped : []);
        if (!isset($result['checks']['sqlite_completeness'])) {
            $message = __('SQLite backup is incomplete: some discovered databases were skipped.', 'rms-backup');
            $result['warnings'][] = $message;
            $result['checks']['sqlite_completeness'] = ['status' => 'fail', 'message' => $message];
        }
    }

    /** Static helper to verify a backup by ID with optional passphrase. */
    public static function verify_backup($backup_id, $deep = true, array $options = []) {
        $engine = new self($backup_id, $options);
        return $engine->verify($deep);
    }

    /** Restore progress lives in protected backup storage. */
    public static function get_status_file_path() {
        return RMS_BACKUP_UPLOAD_DIR . '/restore-status.json';
    }

    /** A data marker, not code: Restore_Gate checks for it while a restore is unfinished. */
    public static function get_guard_file_path() {
        return RMS_BACKUP_UPLOAD_DIR . '/restore-active.json';
    }

    public static function get_maintenance_file_path() {
        // Core reads .maintenance only from the WordPress directory.
        return rtrim(wp_normalize_path(ABSPATH), '/') . '/.maintenance';
    }

    /**
     * Core maintenance also locks out administrators. After a reported failure the
     * plugin's own gate keeps visitors out, so core maintenance is lifted while the
     * database still lists this plugin as active.
     */
    private static function after_restore_failure(): void {
        if (!is_file(self::get_guard_file_path()) || !defined('RMS_BACKUP_BASENAME')) { return; }
        wp_cache_flush();
        $active = in_array(RMS_BACKUP_BASENAME, (array) get_option('active_plugins', []), true)
            || (is_multisite() && isset(((array) get_site_option('active_sitewide_plugins', []))[RMS_BACKUP_BASENAME]));
        $maintenance = self::get_maintenance_file_path();
        if ($active && is_file($maintenance) && !Local_Paths::delete_file($maintenance)) {
            throw new \RuntimeException('Cannot lift core maintenance mode.');
        }
    }

    /**
     * Core ignores a .maintenance file older than ten minutes, so long restore
     * phases refresh it. Does nothing unless this process activated maintenance.
     */
    public static function keep_maintenance_alive(): void {
        if (self::$heartbeat_at === null || time() - self::$heartbeat_at < 30) { return; }
        self::touch_maintenance_heartbeat();
        self::$heartbeat_at = time();
    }

    public static function touch_maintenance_heartbeat() {
        $path = self::get_maintenance_file_path();
        Local_Paths::write_text(dirname($path), basename($path), "<?php\n\$upgrading = " . time() . ";\n");
    }

    /** Core maintenance mode plus the marker. No executable file is generated. */
    public static function activate_maintenance_guard() {
        Local_Paths::require_storage_guards(RMS_BACKUP_UPLOAD_DIR);
        self::touch_maintenance_heartbeat();
        self::$heartbeat_at = time();
        $marker = self::get_guard_file_path();
        Local_Paths::write_json(dirname($marker), basename($marker), ['started_at' => time()]);
    }

    public static function deactivate_maintenance_guard() {
        self::$heartbeat_at = null;
        $maint = self::get_maintenance_file_path();
        $guard = self::get_guard_file_path();
        foreach ([$maint, $guard] as $path) {
            if (!file_exists($path) && !is_link($path)) { continue; }
            Local_Paths::resolve(dirname($path), basename($path));
            if (!is_file($path)) { throw new \RuntimeException('Maintenance control is not a regular file.'); }
        }
        foreach ([$maint, $guard] as $path) {
            if (file_exists($path) && (!is_file($path) || !Local_Paths::delete_file($path))) {
                throw new \RuntimeException('Cannot remove maintenance control file.');
            }
        }
    }

    public static function write_status_file(string $phase, array $extra = []) {
        $status_path = self::get_status_file_path();
        $existing = Local_Paths::read_json($status_path) ?? [];

        $data = array_merge($existing, $extra, [
            'phase' => $phase,
            'updated_at' => time(),
        ]);
        if (!isset($data['started_at'])) {
            $data['started_at'] = time();
        }

        // Never leak absolute server paths in status file
        foreach ($data as $k => $v) {
            $k_lower = strtolower((string) $k);
            if (
                in_array($k_lower, ['target_dir', 'backup_dir', 'abspath', 'docroot', 'path'], true) ||
                false !== strpos($k_lower, 'path') ||
                false !== strpos($k_lower, 'dir')
            ) {
                unset($data[$k]);
            }
        }

        Local_Paths::write_metadata_json(dirname($status_path), basename($status_path), $data, JSON_PRETTY_PRINT);
    }

    public static function clear_status_file() {
        $status_path = self::get_status_file_path();
        if (!file_exists($status_path) && !is_link($status_path)) { return; }
        Local_Paths::resolve(dirname($status_path), basename($status_path));
        if (file_exists($status_path) && (!is_file($status_path) || !Local_Paths::delete_file($status_path))) {
            throw new \RuntimeException('Cannot remove restore status file.');
        }
    }

    /**
     * Reads the current restore status without exposing sensitive server paths.
     *
     * @return array|null
     */
    public static function get_status(): ?array {
        $status_path = self::get_status_file_path();
        return Local_Paths::read_json($status_path);
    }

    /** Plain notice shared with metadata consumers; this does not verify a destination baseline. */
    public static function incremental_restore_notice(array $metadata): string {
        if (array_key_exists('incremental', $metadata) && !is_bool($metadata['incremental'])) {
            return __('File dependency metadata could not be verified. This action applies only the selected archive.', 'rms-backup');
        }
        if (($metadata['incremental'] ?? false) !== true) { return ''; }
        $base = array_key_exists('base_backup_id', $metadata) ? $metadata['base_backup_id'] : '';
        if ($base === '' && ($metadata['is_initial_baseline'] ?? false) === true) { return ''; }
        $message = __('This is an incremental file backup. Restore its base and intervening increments first. This action applies only the selected archive; it does not restore or verify the chain.', 'rms-backup');
        if (is_string($base) && preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $base)) {
            /* translators: %s: required base backup identifier. */
            $message .= ' ' . sprintf(__('Required base: %s.', 'rms-backup'), $base);
        }
        return $message;
    }

    private static function inspect_incremental_entry(\ZipArchive $zip, array &$metadata, bool &$has_files, int &$deletion_count): void {
        if ($zip->locateName('incremental-manifest.json') === false) { return; }
        $portable = Local_Paths::read_zip_json($zip, 'incremental-manifest.json');
        $has_files = true; $deletion_count = 0;
        if (($portable['incremental'] ?? null) !== true || !is_array($portable['deleted_files'] ?? null)) { $metadata['incremental'] = null; return; }
        foreach ($portable['deleted_files'] as $path) {
            try { self::archive_entry_path($path); }
            catch (\RuntimeException $error) { $metadata['incremental'] = null; return; }
        }
        foreach (['incremental','base_backup_id','is_initial_baseline'] as $field) {
            if (array_key_exists($field, $portable)) { $metadata[$field] = $portable[$field]; }
        }
        $deletion_count = count($portable['deleted_files']);
    }

    /**
     * Inspects a backup archive and returns metadata, uncompressed size, and size tier.
     *
     * @param string $backup_id
     * @return array
     */
    public static function get_archive_details(string $backup_id, ?string $passphrase = null): array {
        if (!preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/', $backup_id)) {
            throw new \InvalidArgumentException(__('Invalid Backup ID format.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $dir = RMS_BACKUP_UPLOAD_DIR . '/' . $backup_id;
        if (!is_dir($dir)) {
            throw new \RuntimeException(__('Backup directory not found.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $manifest_path = $dir . '/manifest.json';
        $manifest = [];
        if (file_exists($manifest_path) || is_link($manifest_path)) {
            $manifest = Local_Paths::read_json($manifest_path);
            if ($manifest === null) { throw new \RuntimeException('Backup manifest is invalid, oversized or unsafe.'); }
            self::validate_manifest($manifest, $backup_id);
        }

        $parts = self::get_backup_parts($dir);
        $uncompressed_bytes = 0;
        $size_known = !empty($parts);
        $declared_parts = !empty($manifest['parts']) ? $manifest['parts'] : array_keys($manifest['part_sha256'] ?? []);
        if ($declared_parts) {
            $local_names = array_map('basename', $parts);
            // Restore may fetch missing remote parts later; a small local subset
            // cannot certify the complete multipart backup for the web UI gate.
            if (array_diff($declared_parts, $local_names) || array_diff($local_names, $declared_parts)) { $size_known = false; }
        }
        $has_db = !empty($manifest['db']);
        $has_files = !empty($manifest['files']);
        $has_sqlite = !empty($manifest['sqlite_stores']);
        $sqlite_stores = !empty($manifest['sqlite_stores']) && is_array($manifest['sqlite_stores']) ? $manifest['sqlite_stores'] : [];
        $deletion_count = (int) ($manifest['deleted_files_count'] ?? 0);
        $incremental_metadata = $manifest;
        $is_encrypted = !empty($manifest['encrypted']);

        foreach ($parts as $p) {
            if (Archive_Crypto::is_encrypted_file($p)) {
                $is_encrypted = true;
                break;
            }
        }
        $configured_passphrase = self::resolve_passphrase($passphrase);
        // UI metadata must not fully decrypt an arbitrarily large backup before
        // the restore risk gate. Filters may lower/disable, never raise this cap.
        $inspection_cap = 64 * 1024 * 1024;
        $inspection_budget = function_exists('apply_filters') ? apply_filters('rms_backup_ui_encrypted_inspection_budget', $inspection_cap, $backup_id) : $inspection_cap;
        $inspection_remaining = is_int($inspection_budget) ? max(0, min($inspection_cap, $inspection_budget)) : $inspection_cap;

        // If manifest was missing or incomplete, inspect archive parts
        if (empty($manifest) || (!isset($manifest['db']) && !isset($manifest['files'])) || ($is_encrypted && $configured_passphrase !== null && $configured_passphrase !== '')) {
            foreach ($parts as $part_path) {
                $zip_path = $part_path;
                $temporary = null; $zip = null; $opened = false; $primary = null;
                try {
                if (Archive_Crypto::is_encrypted_file($part_path)) {
                    if ($configured_passphrase === null || $configured_passphrase === '') { $size_known = false; continue; }
                    clearstatcache(true, $part_path);
                    $ciphertext_bytes = @filesize($part_path);
                    if (!is_int($ciphertext_bytes) || $ciphertext_bytes < 1 || $ciphertext_bytes > $inspection_remaining) {
                        $size_known = false; continue;
                    }
                    $inspection_remaining -= $ciphertext_bytes;
                    $temporary = Local_Paths::private_temporary_file('wpbp_det_');
                    if ($temporary === false) { $temporary = null; throw new \RuntimeException('Cannot allocate archive inspection temporary file.'); }
                    try {
                        Archive_Crypto::decrypt_file($part_path, $temporary, $configured_passphrase);
                        $zip_path = $temporary;
                    } catch (\Throwable $decryption_error) {
                        // Metadata can remain unknown without a working passphrase,
                        // but private temporary cleanup must still be checked.
                        $size_known = false; continue;
                    }
                }
                $zip = new \ZipArchive();
                if ($zip->open($zip_path) === true) {
                    $opened = true;
                    self::inspect_incremental_entry($zip, $incremental_metadata, $has_files, $deletion_count);
                    for ($i = 0; $i < $zip->numFiles; $i++) {
                        $stat = $zip->statIndex($i);
                        $name = $zip->getNameIndex($i);
                        if (!is_array($stat) || !isset($stat['size']) || !is_int($stat['size']) || $stat['size'] < 0 || !is_string($name)) {
                            throw new \RuntimeException('Cannot inspect complete archive metadata.');
                        }
                        $uncompressed_bytes = self::add_disk_bytes($uncompressed_bytes, $stat['size']);

                        if ($name === 'database.sql') {
                            $has_db = true;
                        } elseif (strpos($name, 'sqlite/') === 0) {
                            $has_sqlite = true;
                            $store_name = basename($name);
                            if ($store_name && !in_array($store_name, $sqlite_stores, true)) {
                                $sqlite_stores[] = $store_name;
                            }
                        } elseif ($name === 'incremental-manifest.json') {
                            // Already read once through the shared bounded metadata inspector.
                        } elseif ($name !== 'manifest.json' && substr($name, -1) !== '/' && substr($name, -1) !== '\\') {
                            $has_files = true;
                        }
                    }
                } else { $size_known = false; }
                } catch (\Throwable $error) { $primary = $error; throw $error; }
                finally { self::cleanup_restore_part($zip, $opened, $temporary, $primary); }
            }
        } else {
            // Manifest is available, calculate uncompressed size from parts if unencrypted
            foreach ($parts as $part_path) {
                if (Archive_Crypto::is_encrypted_file($part_path)) {
                    $size_known = false;
                    continue;
                }
                $zip = new \ZipArchive();
                $opened = false; $primary = null;
                try {
                if ($zip->open($part_path) === true) {
                    $opened = true;
                    self::inspect_incremental_entry($zip, $incremental_metadata, $has_files, $deletion_count);
                    for ($i = 0; $i < $zip->numFiles; $i++) {
                        $stat = $zip->statIndex($i);
                        if (!is_array($stat) || !isset($stat['size']) || !is_int($stat['size']) || $stat['size'] < 0) {
                            throw new \RuntimeException('Cannot inspect complete archive metadata.');
                        }
                        $uncompressed_bytes = self::add_disk_bytes($uncompressed_bytes, $stat['size']);
                    }
                } else { $size_known = false; }
                } catch (\Throwable $error) { $primary = $error; throw $error; }
                finally { self::cleanup_restore_part($zip, $opened, null, $primary); }
            }
        }

        // If uncompressed bytes could not be calculated from unencrypted parts, estimate from manifest size
        if (!$size_known && $uncompressed_bytes === 0 && array_key_exists('size_bytes', $manifest)) {
            $uncompressed_bytes = self::estimate_manifest_expansion($manifest['size_bytes']);
        }

        $thresholds = function_exists('apply_filters') ? apply_filters('rms_backup_ui_restore_thresholds', [
            'warning_bytes' => 300 * 1024 * 1024,      // 300 MB
            'danger_bytes'  => 2 * 1024 * 1024 * 1024,  // 2 GB
        ], $backup_id) : [
            'warning_bytes' => 300 * 1024 * 1024,
            'danger_bytes'  => 2 * 1024 * 1024 * 1024,
        ];

        $warning_bytes = is_array($thresholds) ? ($thresholds['warning_bytes'] ?? 314572800) : 314572800;
        $danger_bytes = is_array($thresholds) ? ($thresholds['danger_bytes'] ?? 2147483648) : 2147483648;
        if (!is_int($warning_bytes) || !is_int($danger_bytes) || $warning_bytes < 1 || $danger_bytes < $warning_bytes) {
            $warning_bytes = 314572800; $danger_bytes = 2147483648;
        }
        $format_threshold = static function (int $bytes): string { return function_exists('size_format') ? size_format($bytes) : $bytes . ' bytes'; };

        if (!$size_known) {
            $tier = 'danger';
            $warning_text = __('The uncompressed archive size could not be verified. Provide the encryption passphrase for inspection, or use WP-CLI. Web restore requires explicit risk acknowledgement.', 'rms-backup');
        } elseif ($uncompressed_bytes >= $danger_bytes) {
            $tier = 'danger';
            /* translators: %s: uncompressed archive size threshold. */
            $warning_text = sprintf(__('Archive exceeds %s uncompressed. Web-based restore may hit server execution time or memory limits. We strongly recommend WP-CLI restore.', 'rms-backup'), $format_threshold($danger_bytes));
        } elseif ($uncompressed_bytes >= $warning_bytes) {
            $tier = 'warning';
            /* translators: %s: uncompressed archive size threshold. */
            $warning_text = sprintf(__('Archive exceeds %s uncompressed. If your server has low PHP timeout limits, consider restoring via WP-CLI.', 'rms-backup'), $format_threshold($warning_bytes));
        } else {
            $tier = 'safe';
            $warning_text = '';
        }

        $size_formatted = !$size_known ? __('Unknown', 'rms-backup') : (function_exists('size_format') ? size_format($uncompressed_bytes) : sprintf('%.2f MB', $uncompressed_bytes / (1024 * 1024)));
        if (!$size_known && (($incremental_metadata['incremental'] ?? null) !== true || (($incremental_metadata['is_initial_baseline'] ?? false) === true && ($incremental_metadata['base_backup_id'] ?? '') === ''))) {
            $incremental_metadata['incremental'] = null;
        } elseif (!array_key_exists('incremental', $incremental_metadata)) { $incremental_metadata['incremental'] = false; }

        return [
            'backup_id' => $backup_id,
            'uncompressed_bytes' => $uncompressed_bytes,
            'size_known' => $size_known,
            'size_formatted' => $size_formatted,
            'tier' => $tier,
            'warning_bytes' => $warning_bytes,
            'danger_bytes' => $danger_bytes,
            'warning_text' => $warning_text,
            'cli_cmd' => 'wp backup-pro restore ' . escapeshellarg($backup_id),
            'has_db' => $has_db,
            'has_sqlite' => $has_sqlite,
            'sqlite_stores' => $sqlite_stores,
            'has_files' => $has_files,
            'deletion_count' => $deletion_count,
            'incremental' => is_bool($incremental_metadata['incremental']) ? $incremental_metadata['incremental'] : null,
            'incremental_warning' => self::incremental_restore_notice($incremental_metadata),
            'encrypted' => $is_encrypted,
            'has_passphrase' => $configured_passphrase !== null && $configured_passphrase !== '',
        ];
    }

    public static function calculate_required_disk_space($backup_id, array $options = []) {
        return self::disk_space_requirements($backup_id, $options)['total'];
    }

    private static function disk_space_requirements($backup_id, array $options): array {
        if (!is_string($backup_id) || !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $backup_id)) { throw new \RuntimeException('Invalid backup ID for disk-space inspection.'); }
        $dir = Local_Paths::resolve(RMS_BACKUP_UPLOAD_DIR, $backup_id);
        $manifest_file = $dir . '/manifest.json';
        $manifest = Local_Paths::read_json($manifest_file) ?? [];

        $parts = self::get_backup_parts($dir);
        $uncompressed = 0;
        $site_bytes = 0; $temporary_bytes = 0; $encrypted_bytes = 0;
        $do_files = !isset($options['restore_files']) || !empty($options['restore_files']);

        foreach ($parts as $part_path) {
            if (Archive_Crypto::is_encrypted_file($part_path)) {
                clearstatcache(true, $part_path);
                $size = @filesize($part_path);
                if (!is_int($size) || $size < 1) { throw new \RuntimeException('Cannot inspect encrypted archive file size.'); }
                $temporary_bytes = max($temporary_bytes, $size);
                $encrypted_bytes = self::add_disk_bytes($encrypted_bytes, $size);
                continue;
            }
            $zip = new \ZipArchive();
            $opened = false; $primary = null;
            try {
                if ($zip->open($part_path) !== true) { throw new \RuntimeException('Cannot inspect archive disk requirements.'); }
                $opened = true;
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $stat = $zip->statIndex($i);
                    $name = $zip->getNameIndex($i);
                    if (!is_array($stat) || !isset($stat['size']) || !is_int($stat['size']) || $stat['size'] < 0 || !is_string($name)) { throw new \RuntimeException('Invalid archive disk-size metadata.'); }
                    if ($name === 'database.sql' || strpos($name, 'sqlite/') === 0) {
                        $uncompressed = self::add_disk_bytes($uncompressed, $stat['size']);
                    } elseif ($do_files) {
                        $site_bytes = self::add_disk_bytes($site_bytes, $stat['size']);
                        $uncompressed = self::add_disk_bytes($uncompressed, $stat['size']);
                    }
                }
            } catch (\Throwable $error) { $primary = $error; throw $error; }
            finally { self::cleanup_restore_part($zip, $opened, null, $primary); }
        }

        if ($encrypted_bytes > 0) {
            $encrypted_estimate = self::estimate_manifest_expansion($encrypted_bytes);
            $uncompressed = self::add_disk_bytes($uncompressed, $encrypted_estimate);
        }
        if (($uncompressed === 0 || $encrypted_bytes > 0) && array_key_exists('size_bytes', $manifest)) {
            $uncompressed = max($uncompressed, self::estimate_manifest_expansion($manifest['size_bytes']));
        }

        $archive_total_size = 0;
        foreach ($parts as $p) {
            clearstatcache(true, $p);
            $size = @filesize($p);
            if (!is_int($size) || $size < 1) { throw new \RuntimeException('Cannot inspect archive file size.'); }
            $archive_total_size = self::add_disk_bytes($archive_total_size, $size);
        }
        $safety_estimate = self::add_disk_bytes($archive_total_size, intdiv($archive_total_size, 2));
        $buffer = 52428800; // 50 MB

        return [
            'total' => self::add_disk_bytes(self::add_disk_bytes($uncompressed, $safety_estimate), $buffer),
            'site' => $do_files ? self::add_disk_bytes($temporary_bytes > 0 ? max($site_bytes, $uncompressed) : $site_bytes, $buffer) : 0,
            'temporary' => $temporary_bytes > 0 ? self::add_disk_bytes($temporary_bytes, $buffer) : 0,
        ];
    }

    private static function add_disk_bytes(int $total, int $bytes): int {
        if ($total < 0 || $bytes < 0 || $total > PHP_INT_MAX - $bytes) { throw new \RuntimeException('Archive disk-size estimate exceeds the supported integer range.'); }
        return $total + $bytes;
    }

    private static function estimate_manifest_expansion($size): int {
        if ((!is_int($size) && !is_string($size)) || !ctype_digit((string) $size) || filter_var($size, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]) === false) { throw new \RuntimeException('Invalid manifest disk-size estimate.'); }
        $size = (int) $size;
        return self::add_disk_bytes(self::add_disk_bytes($size, $size), intdiv($size, 2));
    }

    /** Close ZIP before unlinking plaintext; every cleanup action gets its own attempt. */
    private static function cleanup_restore_part($zip, bool $opened, ?string $temporary, ?\Throwable $primary): void {
        $failure = null;
        try {
            if ($opened && !$zip->close()) { throw new \RuntimeException('Cannot close restore archive.'); }
        } catch (\Throwable $error) { $failure = $error; }
        try {
            if ($temporary !== null && file_exists($temporary) && !Local_Paths::delete_file($temporary)) {
                throw new \RuntimeException('Cannot remove decrypted restore temporary file.');
            }
        } catch (\Throwable $error) { $failure = $failure ?? $error; }
        if ($failure !== null) {
            if ($primary === null) { throw $failure; }
            try { Logger::error('Restore part cleanup failed; inspect private temporary storage.'); } catch (\Throwable $ignored) { /* Preserve the original restore failure. */ }
        }
    }

    /** Preserve an operation's primary failure; a close-only failure is not success. */
    private static function close_restore_stream($stream, ?\Throwable $primary = null): void {
        try {
            if (is_resource($stream) && !fclose($stream)) { throw new \RuntimeException('Cannot close restore stream.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Reads archive data in 64 KB chunks from a stream; archives can exceed available memory and WP_Filesystem has no streaming API.
        } catch (\Throwable $error) {
            if ($primary === null) { throw $error; }
        }
    }

    /** Restore actual session values and close input independently on every exit. */
    private static function finish_sql_import($database, $handle, ?\Throwable $primary, array $session): void {
        $reset_error = SQL_Session::restore($database, $session);
        self::close_restore_stream($handle, $primary ?? $reset_error);
        if ($primary === null && $reset_error !== null) {
            throw new \RuntimeException('Cannot restore database session after import.', 0, $reset_error); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    /** Portable archive semantics shared by Verify and import, independent of live targets. */
    private static function verify_part_layout(\ZipArchive $zip, array &$files, array &$directories, array &$deletions): void {
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = $zip->getNameIndex($i);
            $path = self::archive_entry_path($name);
            if ($zip->locateName($name) !== $i) { throw new \RuntimeException('Duplicate archive entry name.'); }
            if ($path === 'incremental-manifest.json') {
                $metadata = Local_Paths::read_zip_json($zip, $name);
                if (($metadata['incremental'] ?? null) !== true || !is_array($metadata['deleted_files'] ?? null)) { throw new \RuntimeException('Invalid incremental archive metadata.'); }
                foreach ($metadata['deleted_files'] as $deleted) { $deletions[self::archive_entry_path($deleted)] = true; }
            }
            self::register_payload_target($files, $directories, $path, substr($name, -1) === '/' || substr($name, -1) === '\\');
        }
        self::validate_deletion_overlap($files, $directories, $deletions);
    }

    /** An incremental plan must not publish a path and then delete that same target. */
    private static function validate_deletion_overlap(array $files, array $directories, array $deletions): void {
        foreach ($deletions as $path => $_) {
            if (isset($files[$path]) || isset($directories[$path])) { throw new \RuntimeException('Incremental deletion conflicts with an archived payload target.'); }
        }
    }

    /** Internal payloads also have one unambiguous target across the entire set. */
    private static function register_payload_target(array &$files, array &$directories, string $path, bool $directory): void {
        if (($path === 'sqlite' && !$directory)
            || ($directory && in_array($path, ['database.sql', 'incremental-manifest.json', 'sqlite/sqlite-manifest.json'], true))
            || strpos($path, 'database.sql/') === 0 || strpos($path, 'incremental-manifest.json/') === 0
            || strpos($path, 'sqlite/sqlite-manifest.json/') === 0) {
            throw new \RuntimeException('Reserved backup payload has an invalid file/directory shape.');
        }
        self::register_restore_path($files, $directories, $path, $directory);
    }

    /** Validate a whole part's public file/directory plan before its first write. */
    private static function register_restore_path(array &$files, array &$directories, string $path, bool $directory): void {
        if (isset($files[$path]) || (!$directory && isset($directories[$path]))) { throw new \RuntimeException('Duplicate or conflicting restore target.'); }
        $parent = dirname($path);
        while ($parent !== '.' && $parent !== '') {
            if (isset($files[$parent])) { throw new \RuntimeException('A restore file is also used as a directory.'); }
            $directories[$parent] = true;
            $parent = dirname($parent);
        }
        if ($directory) { $directories[$path] = true; } else { $files[$path] = true; }
    }

    /** One policy for both restored entries and incremental deletion targets. */
    private static function archive_entry_path($entry): string {
        if (!is_string($entry) || $entry === '' || strpos($entry, "\0") !== false) { throw new \RuntimeException('Unsafe archive path.'); }
        $path = str_replace('\\', '/', $entry);
        if ($path[0] === '/' || preg_match('/^[a-z]:/i', $path)) { throw new \RuntimeException('Unsafe absolute archive path.'); }
        $path = rtrim($path, '/');
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') { throw new \RuntimeException('Unsafe archive path segment.'); }
        }
        // Payload routing must not fall through to public files under a case alias.
        $folded = strtolower($path);
        if (($folded === 'database.sql' && $path !== 'database.sql')
            || ($folded === 'incremental-manifest.json' && $path !== 'incremental-manifest.json')
            || ($folded === 'sqlite' && $path !== 'sqlite')
            || (strpos($folded, 'sqlite/') === 0 && strpos($path, 'sqlite/') !== 0)) {
            throw new \RuntimeException('Noncanonical reserved backup payload path.');
        }
        return $path;
    }

    private static function restore_payload_path($entry): ?string {
        $path = self::archive_entry_path($entry);
        if (Runtime_Locks::contains($path)) { return null; }
        $comparison = strtolower(wp_normalize_path(Site_Paths::path($path)));
        $controls = [self::get_maintenance_file_path(), self::get_guard_file_path(), self::get_status_file_path(), rtrim(wp_normalize_path(ABSPATH), '/') . '/wp-config.php',
            // Recovery control files written into wp-content by other releases.
            Site_Paths::path('wp-content/wpbp-restore-status.json'), Site_Paths::path('wp-content/mu-plugins/wpbp-restore-guard.php')];
        foreach ($controls as $control) {
            $control = wp_normalize_path($control);
            $control = strtolower($control);
            if ($comparison === $control || strpos($comparison, rtrim($control, '/') . '/') === 0) { return null; }
        }
        $storage = strtolower(rtrim(wp_normalize_path(RMS_BACKUP_UPLOAD_DIR), '/'));
        if ($comparison === $storage || strpos($comparison, $storage . '/') === 0) { return null; }
        // Preserve the legacy storage-directory exclusion for portable archives.
        if (defined('RMS_BACKUP_DIR') && (stripos($path, RMS_BACKUP_DIR . '/') !== false || strcasecmp($path, RMS_BACKUP_DIR) === 0)) { return null; }
        return $path . (substr($entry, -1) === '/' || substr($entry, -1) === '\\' ? '/' : '');
    }

    /** Validate public paths and selected deletions without publishing payloads. */
    private static function preflight_restore_layout(\ZipArchive $zip, bool $do_files, bool $apply_deletions, array &$planned_files, array &$planned_directories): ?array {
        $incremental = null;
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $entry_name = $zip->getNameIndex($i);
            if ($entry_name === false) { throw new \RuntimeException('Cannot enumerate restore archive entries.'); }
            $candidate = self::restore_payload_path($entry_name);
            if ($candidate === null) { continue; }
            $directory = substr($candidate, -1) === '/';
            $relative = rtrim($candidate, '/');
            $control = in_array($relative, ['database.sql', 'incremental-manifest.json', 'sqlite'], true)
                || strpos($relative, 'sqlite/') === 0 || strpos($relative, 'database.sql/') === 0 || strpos($relative, 'incremental-manifest.json/') === 0;
            if ($control || $do_files) { self::register_payload_target($planned_files, $planned_directories, $relative, $directory); }
            if ($candidate === 'incremental-manifest.json') {
                $incremental = Local_Paths::read_zip_json($zip, $entry_name);
                if ($do_files && $apply_deletions) {
                    if (($incremental['incremental'] ?? null) !== true || !is_array($incremental['deleted_files'] ?? null)) { throw new \RuntimeException('Invalid incremental deletion metadata.'); }
                    foreach ($incremental['deleted_files'] as $deleted) {
                        $deleted = self::restore_payload_path($deleted);
                        if ($deleted !== null) { Site_Paths::resolve($deleted); }
                    }
                }
                continue;
            }
            if ($control || !$do_files) { continue; }
            $target = Site_Paths::resolve($relative);
            if (($directory && file_exists($target) && !is_dir($target)) || (!$directory && is_dir($target))) {
                throw new \RuntimeException('Restore file and directory targets conflict.');
            }
        }
        return $incremental;
    }

    /** Check the entire set before the first live payload write; keep one decrypted part at a time. */
    private static function preflight_restore_parts(array $parts, bool $do_files, bool $apply_deletions, string $passphrase): void {
        $files = []; $directories = []; $deletions = [];
        foreach ($parts as $part_path) {
            $zip_path = $part_path; $temporary = null; $zip = null; $opened = false; $primary = null;
            try {
                if (Archive_Crypto::is_encrypted_file($part_path)) {
                    $temporary = Local_Paths::private_temporary_file('wpbp_res_plan_');
                    if ($temporary === false) { $temporary = null; throw new \RuntimeException('Cannot allocate restore preflight output.'); }
                    $zip_path = $temporary;
                    Archive_Crypto::decrypt_file($part_path, $zip_path, $passphrase);
                }
                $zip = new \ZipArchive();
                if ($zip->open($zip_path, \ZipArchive::CHECKCONS) !== true) { throw new \RuntimeException('Cannot open restore part during preflight.'); }
                $opened = true;
                $incremental = self::preflight_restore_layout($zip, $do_files, $apply_deletions, $files, $directories);
                if ($do_files && $apply_deletions && is_array($incremental)) {
                    foreach ($incremental['deleted_files'] as $deleted) {
                        $deleted = self::restore_payload_path($deleted);
                        if ($deleted !== null) { $deletions[rtrim($deleted, '/')] = true; }
                    }
                }
                if (!$zip->close()) { throw new \RuntimeException('Cannot close restore preflight archive.'); }
                $opened = false;
            } catch (\Throwable $error) { $primary = $error; throw $error; }
            finally { self::cleanup_restore_part($zip, $opened, $temporary, $primary); }
        }
        self::validate_deletion_overlap($files, $directories, $deletions);
    }

    /**
     * Executes the restore process.
     *
     * @param array $options Optional search, replacement and migration parameters.
     * @return array Restore result counters.
     * @throws \RuntimeException If extraction or import fails.
     */
    public function restore(array $options = []) {
        if (function_exists('set_time_limit')) { @set_time_limit(0); } // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A backup or restore step started by an administrator may run longer than max_execution_time; WordPress has no API for this.
        if (function_exists('ignore_user_abort')) { @ignore_user_abort(true); }

        if (!class_exists('\\ZipArchive')) {
            throw new \RuntimeException(__('PHP ZipArchive extension is required for restore.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        if (!preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/', $this->backup_id)) {
            throw new \RuntimeException(__('Invalid Backup ID format.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        if (is_link($this->backup_dir) || !file_exists($this->backup_dir) || !is_dir($this->backup_dir)) {
            throw new \RuntimeException(__('Backup directory not found.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        // A missing legacy manifest is supported; a present invalid one is not
        // permission to discard integrity metadata and restore arbitrary parts.
        $manifest = [];
        $manifest_file = $this->backup_dir . '/manifest.json';
        if (file_exists($manifest_file) || is_link($manifest_file)) {
            $manifest = Local_Paths::read_json($manifest_file);
            if ($manifest === null) { throw new \RuntimeException('Backup manifest is invalid, oversized or unsafe.'); }
            self::validate_manifest($manifest, $this->backup_id);
        }
        // A historical checksum-only manifest is also an authoritative part inventory.
        if (empty($manifest['parts']) && !empty($manifest['part_sha256'])) { $manifest['parts'] = array_keys($manifest['part_sha256']); }
        if (!empty($manifest['parts']) && array_diff(array_map('basename', self::get_backup_parts($this->backup_dir)), $manifest['parts'])) {
            throw new \RuntimeException('Archive directory contains parts not listed in the manifest.');
        }

        $do_db = !isset($options['restore_db']) || !empty($options['restore_db']);
        $do_sqlite = !isset($options['restore_sqlite']) || !empty($options['restore_sqlite']);
        $do_files = !isset($options['restore_files']) || !empty($options['restore_files']);

        $disk_requirements = self::disk_space_requirements($this->backup_id, $options);
        // Decrypted parts are staged in backup storage, next to the restore staging files.
        Backup_Engine::verify_disk_space(self::add_disk_bytes($disk_requirements['total'], $disk_requirements['temporary']));
        if ($disk_requirements['site'] > 0) { Backup_Engine::verify_disk_space($disk_requirements['site'], Site_Paths::path('wp-content')); }
        Backup_Engine::acquire_lock('restore_' . $this->backup_id);

        $temp_sql = $this->backup_dir . '/restore_temp_database.sql';
        $temp_sqlite_dir = $this->backup_dir . '/restore_temp_sqlite';
        try {
        self::activate_maintenance_guard();
        self::write_status_file('safety_snapshot', ['backup_id' => $this->backup_id]);

        $safety_snapshot_id = null;
        if (empty($options['skip_safety_snapshot'])) {
            try {
                Logger::info('Creating scope-aware Safety Snapshot before restore...');
                $safety_scope = [
                    'backup_db'         => $do_db,
                    'backup_sqlite'     => $do_sqlite,
                    'backup_files'      => $do_files,
                    'incremental_files' => false,
                    'keep_backups' => 0,
                    'delete_local_after_upload' => false,
                    'ftp_enabled' => false,
                    's3_enabled' => false,
                    'gdrive_enabled' => false,
                ];
                $safety_engine = new Backup_Engine(null, $safety_scope);
                $safety_res = $safety_engine->start_backup('restore_' . $this->backup_id);
                $safety_snapshot_id = $safety_res['id'] ?? null;
                if (!is_string($safety_snapshot_id) || !is_file(RMS_BACKUP_UPLOAD_DIR . '/' . $safety_snapshot_id . '/manifest.json') || (self::verify_backup($safety_snapshot_id, false)['status'] ?? '') !== 'valid') {
                    throw new \RuntimeException('Safety snapshot verification failed.');
                }
                Logger::info(sprintf('Safety Snapshot %s created successfully.', $safety_snapshot_id));
                self::write_status_file('safety_snapshot', ['safety_snapshot_id' => $safety_snapshot_id]);
            } catch (\Throwable $se) {
                Logger::error('Safety snapshot creation failed: ' . $se->getMessage());
                self::write_status_file('failed', ['error' => 'Safety snapshot failed; restore has not started.']);
                self::deactivate_maintenance_guard();
                throw new \RuntimeException('Safety snapshot failed; restore has not started.', 0, $se);
            }
        }

        $journal = [
            'backup_id' => $this->backup_id,
            'safety_snapshot_id' => $safety_snapshot_id,
            'do_db' => $do_db,
            'do_sqlite' => $do_sqlite,
            'do_files' => $do_files,
            'created_at' => time(),
        ];
        Local_Paths::write_json($this->backup_dir, 'restore-journal.json', $journal);
        self::write_status_file('extracting', ['safety_snapshot_id' => $safety_snapshot_id]);

            // 1. Ensure all archive parts are present locally (pull from remote storage if deleted locally)
            $pulled_from_cloud = $this->ensure_local_parts($manifest);

            $parts = self::get_backup_parts($this->backup_dir);
            if (!empty($manifest['parts']) && is_array($manifest['parts'])) {
                $parts = array_map(fn($name) => $this->backup_dir . '/' . $name, $manifest['parts']);
            }

            if (empty($parts)) {
                throw new \RuntimeException(__('No local archive parts found for this backup, and remote download failed or is not configured.', 'rms-backup'));
            }

            $has_encrypted_parts = false;
            foreach ($parts as $p) {
                if (Archive_Crypto::is_encrypted_file($p)) {
                    $has_encrypted_parts = true;
                    break;
                }
            }

            $passphrase = self::resolve_passphrase($options['passphrase'] ?? null, $this->options['passphrase'] ?? null);
            if ($has_encrypted_parts && ($passphrase === null || $passphrase === '')) {
                throw new \RuntimeException(__('This backup archive is encrypted. Please provide the decryption passphrase.', 'rms-backup'));
            }

            // 2. Verify SHA-256 checksums of archive parts if present in manifest
            if (!empty($manifest['part_sha256']) && is_array($manifest['part_sha256'])) {
                foreach ($parts as $part_path) {
                    $base = basename($part_path);
                    if (!empty($manifest['part_sha256'][$base])) {
                        $actual_hash = hash_file('sha256', $part_path);
                        if (!hash_equals(strtolower((string) $manifest['part_sha256'][$base]), (string) $actual_hash)) {
                            throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Archive part "%s" failed SHA-256 integrity verification.', 'rms-backup'), $base));
                        }
                    }
                }
            }

            Logger::info(sprintf('Starting restore for backup %s (%d parts)...', $this->backup_id, count($parts)));

            if (file_exists($temp_sql)) {
                @Local_Paths::delete_file($temp_sql);
            }
            if (is_dir($temp_sqlite_dir)) {
                Backup_Engine::delete_directory($temp_sqlite_dir);
            }

            $files_restored = 0;
            $files_deleted = 0;
            $db_restored = false;
            $queries_executed = 0;
            $sqlite_restored = 0;
            $replaced_rows = 0;
            $apply_deletions = !empty($options['apply_deletions']);
            $incremental_manifest = null;

            // Preserve current site URL before importing DB if auto-migration is requested
            $target_site_url = site_url();

            self::preflight_restore_parts($parts, $do_files, $apply_deletions, (string) $passphrase);
            self::write_status_file('extracting_files');

            foreach ($parts as $part_path) {
                $zip_path = $part_path;
                $temporary = null; $zip = null; $zip_opened = false; $primary = null;
                try {
                    if (Archive_Crypto::is_encrypted_file($part_path)) {
                        $temporary = Local_Paths::private_temporary_file('wpbp_res_dec_');
                        if ($temporary === false) { $temporary = null; throw new \RuntimeException('Cannot allocate decrypted restore temporary file.'); }
                        $zip_path = $temporary;
                        Archive_Crypto::decrypt_file($part_path, $zip_path, (string) $passphrase);
                    }
                    $zip = new \ZipArchive();
                    if ($zip->open($zip_path, \ZipArchive::CHECKCONS) !== true) {
                        throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Failed to open archive part: %s', 'rms-backup'), basename($part_path)));
                    }
                    $zip_opened = true;

                // Repeat target validation immediately before publication in case the filesystem changed.
                $planned_files = []; $planned_directories = [];
                $part_incremental_manifest = self::preflight_restore_layout($zip, $do_files, $apply_deletions, $planned_files, $planned_directories);

                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $entry_name = $zip->getNameIndex($i);
                    if ($entry_name === false) {
                        throw new \RuntimeException('Cannot enumerate restore archive entries.');
                    }

                    self::keep_maintenance_alive();
                    $normalized_entry = self::restore_payload_path($entry_name);
                    if ($normalized_entry === null) { continue; }

                    // Extract database.sql to temporary restore path instead of web root
                    if ($normalized_entry === 'database.sql') {
                        if ($do_db) {
                            Local_Paths::write_entry($zip, $entry_name, $this->backup_dir, 'restore_temp_database.sql', 0600);
                        }
                        continue;
                    }

                    // Read incremental-manifest.json metadata without extracting it into web root
                    if ($normalized_entry === 'incremental-manifest.json') {
                        $incremental_manifest = $part_incremental_manifest;
                        continue;
                    }

                    // Extract sqlite/* snapshots and sqlite-manifest.json into staging directory
                    if (strpos($normalized_entry, 'sqlite/') === 0) {
                        if ($do_sqlite) {
                            if (substr($normalized_entry, -1) === '/') {
                                Local_Paths::directory($this->backup_dir, 'restore_temp_sqlite/' . rtrim($normalized_entry, '/'));
                                continue;
                            }
                            Local_Paths::write_entry($zip, $entry_name, $this->backup_dir, 'restore_temp_sqlite/' . $normalized_entry, 0600);
                        }
                        continue;
                    }

                    if (!$do_files) {
                        continue;
                    }

                    [$target_root, $target_relative] = Site_Paths::locate($normalized_entry);

                    // Directory entry
                    if (substr($normalized_entry, -1) === '/') {
                        if ($target_relative !== '') { Local_Paths::directory($target_root, $target_relative); }
                        continue;
                    }

                    $target_file = Site_Paths::resolve($normalized_entry);
                    $mode = is_file($target_file) ? (fileperms($target_file) & 0777) : (defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644);
                    Local_Paths::write_entry($zip, $entry_name, $target_root, $target_relative, $mode);
                    $files_restored++;
                }

                if (!$zip->close()) { throw new \RuntimeException('Cannot close restore archive.'); }
                $zip_opened = false;
                } catch (\Throwable $error) {
                    $primary = $error;
                    throw $error;
                } finally {
                    self::cleanup_restore_part($zip, $zip_opened, $temporary, $primary);
                }
            }

            // Apply incremental file deletions if requested and present in incremental-manifest.json
            if ($do_files && $apply_deletions && is_array($incremental_manifest) && !empty($incremental_manifest['deleted_files']) && is_array($incremental_manifest['deleted_files'])) {
                // Validate the whole deletion plan before removing its first live file.
                $deletion_plan = [];
                foreach ($incremental_manifest['deleted_files'] as $del_rel) {
                    $del_rel = self::restore_payload_path($del_rel);
                    if ($del_rel === null) { continue; }
                    Site_Paths::resolve($del_rel);
                    $deletion_plan[$del_rel] = true;
                }
                foreach (array_keys($deletion_plan) as $del_rel) {
                    // Recheck confinement immediately before use as well as during preflight.
                    $del_abs = Site_Paths::resolve($del_rel);
                    if (is_file($del_abs) && !is_link($del_abs)) {
                        if (@Local_Paths::delete_file($del_abs)) {
                            $files_deleted++;
                        } else {
                            throw new \RuntimeException('Incremental file deletion failed.');
                        }
                    }
                }
            }

            // 3. Import MySQL database if present and enabled
            if ($do_db && file_exists($temp_sql) && filesize($temp_sql) > 0) {
                self::touch_maintenance_heartbeat();
                self::write_status_file('restoring_db');
                $storage_identity = Storage_Locator::identity();
                try { $queries_executed = $this->import_sql_file($temp_sql); }
                finally { Storage_Locator::restore_identity($storage_identity); }
                $db_restored = true;
                @Local_Paths::delete_file($temp_sql);
            }

            // 4. Perform Serialized-Safe Domain Search & Replace if requested or if migrating domains
            $search_str = isset($options['search']) ? trim((string) $options['search']) : '';
            $replace_str = isset($options['replace']) ? trim((string) $options['replace']) : '';

            if ($do_db && $search_str === '' && !empty($options['auto_migrate_url']) && !empty($manifest['site_url'])) {
                $source_url = rtrim((string) $manifest['site_url'], '/');
                $dest_url = rtrim((string) $target_site_url, '/');
                if ($source_url !== '' && $dest_url !== '' && $source_url !== $dest_url) {
                    $search_str = $source_url;
                    $replace_str = $dest_url;
                }
            }

            if ($do_db && $search_str !== '' && $replace_str !== '' && $search_str !== $replace_str) {
                $replaced_rows = $this->perform_search_replace($search_str, $replace_str);
                Logger::info(sprintf('Executed serialized-safe Search & Replace ("%s" -> "%s"): %d rows updated.', $search_str, $replace_str, $replaced_rows));
            }

            // 5. Atomically restore SQLite databases (runs after MySQL restore so token/storage options are reconciled)
            if ($do_sqlite && is_dir($temp_sqlite_dir . '/sqlite')) {
                self::touch_maintenance_heartbeat();
                self::write_status_file('restoring_sqlite');
                $sqlite_manager = new SQLite_Manager();
                $sqlite_res = $sqlite_manager->restore_snapshots($temp_sqlite_dir);
                $sqlite_restored = (int) ($sqlite_res['restored_count'] ?? 0);
                Backup_Engine::delete_directory($temp_sqlite_dir);
            }

            if (function_exists('wp_cache_flush')) {
                @wp_cache_flush();
            }

            self::write_status_file('complete');
            self::deactivate_maintenance_guard();

            Backup_Engine::release_lock('restore_' . $this->backup_id);

            Logger::info(sprintf(
                'Restore completed for %s: %d files restored, %d SQL queries executed, %d SQLite stores restored.',
                $this->backup_id,
                $files_restored,
                $queries_executed,
                $sqlite_restored
            ));

            return [
                'files_restored' => $files_restored,
                'files_deleted' => $files_deleted,
                'db_restored' => $db_restored,
                'queries_executed' => $queries_executed,
                'sqlite_restored' => $sqlite_restored,
                'replaced_rows' => $replaced_rows,
                'pulled_from_cloud' => $pulled_from_cloud,
            ];
        } catch (\Throwable $e) {
            $restore_primary_error = $e;
            try {
                $failure_status = ['error' => $e->getMessage()];
                if (isset($safety_snapshot_id) && is_string($safety_snapshot_id)) {
                    $failure_status['safety_snapshot_id'] = $safety_snapshot_id;
                }
                self::write_status_file('failed', $failure_status);
            } catch (\Throwable $status_error) {
                Logger::error('Cannot persist restore failure status: ' . $status_error->getMessage());
            }

            if (file_exists($temp_sql)) {
                @Local_Paths::delete_file($temp_sql);
            }
            // Note: $temp_sqlite_dir is intentionally preserved on failure so staged SQLite snapshots and manifest remain available for recovery.
            Logger::error(sprintf('Restore failed for %s: %s', $this->backup_id, $e->getMessage()));
            try { self::after_restore_failure(); }
            catch (\Throwable $maintenance_error) { Logger::error('Cannot adjust maintenance after the failed restore: ' . $maintenance_error->getMessage()); }
            throw new \RuntimeException($e->getMessage(), (int) $e->getCode(), $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        } finally {
            Backup_Engine::release_lock('restore_' . $this->backup_id, $restore_primary_error ?? null);
        }
    }

    /**
     * Ensures all archive parts listed in manifest.json exist locally, pulling missing parts from remote storage.
     *
     * @param array $manifest Decoded manifest.json content.
     * @return int Number of parts downloaded from remote storage.
     * @throws \RuntimeException If a required remote part cannot be downloaded.
     */
    private function ensure_local_parts(array $manifest) {
        $part_names = !empty($manifest['parts']) && is_array($manifest['parts']) ? $manifest['parts'] : [];
        if (empty($part_names)) {
            return 0;
        }

        foreach ($part_names as $name) {
            if (!is_string($name) || !preg_match('/^backup_part\d+\.zip(\.enc)?$/D', $name)) { throw new \RuntimeException('Invalid archive part in manifest.'); }
        }
        $storage = null;
        $downloaded = 0;
        foreach ($part_names as $part_name) {
            $safe_name = $part_name;
            $local_target = Local_Paths::resolve($this->backup_dir, $safe_name);
            $expected_hash = $manifest['part_sha256'][$safe_name] ?? null;
            if ($expected_hash !== null && (!is_string($expected_hash) || !preg_match('/^[a-f0-9]{64}$/iD', $expected_hash))) { throw new \RuntimeException('Invalid archive checksum in manifest.'); }

            if (is_file($local_target) && filesize($local_target) > 0 && ($expected_hash === null || hash_equals(strtolower($expected_hash), (string) hash_file('sha256', $local_target)))) {
                continue;
            }
            $storage = $storage ?? new Storage_Manager();
            if (!$storage->has_providers()) { throw new \RuntimeException('Required archive part is missing or corrupt and no remote provider is enabled.'); }

            Logger::info(sprintf('Pulling missing archive part %s for backup %s from remote storage...', $safe_name, $this->backup_id));
            if (!$storage->download($this->backup_id, $safe_name, $local_target, $expected_hash)) {
                throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('Failed to download archive part "%s" from remote storage.', 'rms-backup'), $safe_name)); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }
            $downloaded++;
        }

        if ($downloaded > 0 && !empty($manifest['local_deleted'])) {
            $manifest['local_deleted'] = false;
            Local_Paths::write_metadata_json($this->backup_dir, 'manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        }

        return $downloaded;
    }

    /**
     * Streams and executes a SQL dump file statement by statement without loading it all into memory.
     *
     * @param string $sql_file Full path to the SQL dump file.
     * @return int Number of executed SQL statements.
     * @throws \RuntimeException If the SQL file cannot be read.
     */
    private function import_sql_file($sql_file) {
        global $wpdb;

        $handle = @fopen($sql_file, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Reads the SQL dump line by line; dumps can exceed available memory and WP_Filesystem has no streaming API.
        if (!$handle) {
            throw new \RuntimeException(__('Unable to open extracted database.sql for import.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $query_buffer = '';
        $leading_comment = false;
        $framing = ['quote' => '', 'block' => false];
        $delimiter = ';';
        $queries_count = 0;
        $primary_error = null;
        $session = SQL_Session::empty_state();
        try {
            SQL_Session::capture($wpdb, $session);
            if (false === $wpdb->query("SET NAMES 'utf8mb4'") || false === $wpdb->query('SET FOREIGN_KEY_CHECKS = 0')) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
                throw new \RuntimeException(__('Cannot initialize database restore session.', 'rms-backup'));
            }
            $mode = self::sql_import_mode($wpdb);
            while (($line = fgets($handle)) !== false) {
                self::keep_maintenance_alive();
                if ($query_buffer === '') {
                    $line = self::sql_after_leading_comments($line, $leading_comment);
                    if ($line === '') { continue; }
                }
                $trimmed = trim($line);
                if ($query_buffer === '' && preg_match('/^DELIMITER\b/i', $trimmed)) {
                    if (!preg_match('/^DELIMITER[ \t]+([!-~]{1,64})$/iD', $trimmed, $match)) {
                        throw new \RuntimeException(__('Invalid SQL delimiter directive in database dump.', 'rms-backup'));
                    }
                    $delimiter = $match[1];
                    continue;
                }

                $query_buffer .= $line;

                // Compound trigger bodies use a collision-checked client delimiter.
                // Directive lines themselves are never sent to the SQL server.
                if (self::sql_line_terminated($line, $delimiter, $framing, $mode)) {
                    $statement = $delimiter === ';' ? $query_buffer : substr(rtrim($query_buffer), 0, -strlen($delimiter));
                    if (false === $wpdb->query($statement)) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Restore replays complete statements from the SQL dump inside the verified backup archive; dump statements are data and cannot be parameterised.
                        throw new \RuntimeException(__('Database restore statement failed. Restore is incomplete.', 'rms-backup'));
                    }
                    $query_buffer = '';
                    $queries_count++;
                    if (stripos($statement, 'sql_mode') !== false) { $mode = self::sql_import_mode($wpdb); }
                }
            }
            if (!feof($handle)) {
                throw new \RuntimeException(__('Cannot read the complete database dump.', 'rms-backup'));
            }
            if ($leading_comment) { throw new \RuntimeException('Unterminated SQL comment in database dump.'); }
            if (trim($query_buffer) !== '') {
                if ($delimiter !== ';') { throw new \RuntimeException(__('Incomplete compound SQL statement in database dump.', 'rms-backup')); }
                if ($framing['quote'] !== '' || $framing['block']) { throw new \RuntimeException('Unterminated SQL quote or comment in database dump.'); }
                if (false === $wpdb->query($query_buffer)) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Restore replays complete statements from the SQL dump inside the verified backup archive; dump statements are data and cannot be parameterised.
                    throw new \RuntimeException(__('Database restore statement failed. Restore is incomplete.', 'rms-backup'));
                }
                $queries_count++;
            }
        } catch (\Throwable $error) {
            $primary_error = $error;
            throw $error;
        } finally { self::finish_sql_import($wpdb, $handle, $primary_error, $session); }

        return $queries_count;
    }

    /** Strip only ordinary leading comments; let the server interpret version directives. */
    private static function sql_after_leading_comments(string $line, bool &$block): string {
        while (true) {
            if ($block) {
                $end = strpos($line, '*/');
                if ($end === false) { return ''; }
                $line = substr($line, $end + 2);
                $block = false;
            }
            $start = ltrim($line);
            if ($start === '' || $start[0] === '#'
                || preg_match('/^--(?:\s|$)/', $start)) { return ''; }
            if (strncmp($start, '/*', 2) !== 0 || strncmp($start, '/*!', 3) === 0
                || strncmp($start, '/*M!', 4) === 0 || strncmp($start, '/*+', 3) === 0) { return $line; }
            $block = true;
            $line = substr($start, 2);
        }
    }

    /** Parser state belongs to the live SQL session, never the object cache. */
    private static function sql_import_mode($database): array {
        // wpdb::get_var maps a valid empty string to NULL; get_row preserves it.
        $row = $database->get_row('SELECT @@SESSION.sql_mode AS rms_import_mode');
        $value = is_object($row) ? ($row->rms_import_mode ?? null) : null;
        if (!is_string($value) || !empty($database->last_error)) { throw new \RuntimeException('Cannot read SQL mode for database import.'); }
        $modes = explode(',', strtoupper($value));
        return ['backslash' => !in_array('NO_BACKSLASH_ESCAPES', $modes, true), 'ansi' => in_array('ANSI_QUOTES', $modes, true)];
    }

    /** Recognize only a final client delimiter outside SQL quotes and comments. */
    private static function sql_line_terminated(string $line, string $delimiter, array &$state, array $mode): bool {
        $length = strlen($line);
        $end = strlen(rtrim($line)) - strlen($delimiter);
        $candidate = $end >= 0 && substr($line, $end, strlen($delimiter)) === $delimiter;
        for ($i = 0; $i < $length; ++$i) {
            $char = $line[$i];
            if ($state['block']) {
                if ($char === '*' && ($line[$i + 1] ?? '') === '/') { $state['block'] = false; ++$i; }
                continue;
            }
            if ($state['quote'] !== '') {
                $quote = $state['quote'];
                $string = $quote === "'" || ($quote === '"' && !$mode['ansi']);
                if ($string && $mode['backslash'] && $char === '\\') { ++$i; continue; }
                if ($char === $quote) {
                    if (($line[$i + 1] ?? '') === $quote) { ++$i; }
                    else { $state['quote'] = ''; }
                }
                continue;
            }
            if ($candidate && $i === $end) { return true; }
            if ($char === '#' || ($char === '-' && ($line[$i + 1] ?? '') === '-'
                && ($i + 2 >= $length || ord($line[$i + 2]) <= 32))) { return false; }
            if ($char === '/' && ($line[$i + 1] ?? '') === '*') { $state['block'] = true; ++$i; continue; }
            if ($char === "'" || $char === '"' || $char === '`') { $state['quote'] = $char; }
        }
        return false;
    }

    /**
     * Replaces URLs in the installation prefix (network base prefix on multisite).
     * Tables outside that literal prefix are never migration targets.
     *
     * @param string $from Source string (e.g. old domain URL).
     * @param string $to   Replacement string (e.g. new domain URL).
     * @return int Number of database rows updated.
     */
    public function perform_search_replace($from, $to) {
        global $wpdb;

        if ($from === '' || $from === $to) {
            return 0;
        }

        $prefix = Database_Scope::prefix($wpdb);

        $updated_rows = 0;
        $tables = $wpdb->get_results('SHOW FULL TABLES', ARRAY_N); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
        if (!is_array($tables) || !empty($wpdb->last_error)) {
            throw new \RuntimeException('Cannot enumerate database tables for URL migration.');
        }

        foreach ($tables as $t_row) {
            $table = $t_row[0] ?? '';
            $type = isset($t_row[1]) ? strtoupper((string) $t_row[1]) : 'BASE TABLE';
            if (!is_string($table) || strncmp($table, $prefix, strlen($prefix)) !== 0 || $type === 'VIEW') {
                continue;
            }

            $columns = $wpdb->get_results($wpdb->prepare('SHOW COLUMNS FROM %i', $table), ARRAY_A); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
            if (!is_array($columns) || !empty($wpdb->last_error)) {
                throw new \RuntimeException('Cannot inspect database columns for URL migration.');
            }

            $pk_cols = [];
            $text_cols = [];
            foreach ($columns as $col) {
                $col_name = $col['Field'] ?? '';
                $col_type = strtolower((string) ($col['Type'] ?? ''));
                if (($col['Key'] ?? '') === 'PRI') {
                    $pk_cols[] = $col_name;
                }
                if (preg_match('/(char|text|blob|json)/', $col_type)
                    && !preg_match('/\b(?:VIRTUAL|STORED|PERSISTENT)\s+GENERATED\b/i', (string) ($col['Extra'] ?? ''))) {
                    $text_cols[] = $col_name;
                }
            }

            if (empty($pk_cols) || empty($text_cols)) {
                continue;
            }

            $like = '%' . $wpdb->esc_like($from) . '%';
            $select_cols = array_unique(array_merge($pk_cols, $text_cols));
            $select_sql = 'SELECT ' . implode(', ', array_fill(0, count($select_cols), '%i')) . ' FROM %i WHERE (' . implode(' OR ', array_fill(0, count($text_cols), '%i LIKE %s')) . ')';
            $select_args = array_values($select_cols);
            $select_args[] = $table;
            foreach ($text_cols as $tc) { $select_args[] = $tc; $select_args[] = $like; }
            // Spool the selected rows before writes: updating a text PK must not
            // move it ahead of the cursor and cause repeated replacement.
            $spool_path = Local_Paths::private_temporary_file('wpbp_url_');
            $spool = $spool_path === false ? false : fopen($spool_path, 'w+b'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Private (0600) spool file in protected backup storage; WP_Filesystem has no stream API.
            if ($spool === false) {
                if ($spool_path !== false) { Local_Paths::delete_file($spool_path); }
                throw new \RuntimeException('Cannot allocate URL migration temporary stream.');
            }
            $primary_error = null;
            try {
                $spool_stat = fstat($spool);
                if (!$spool_stat || ($spool_stat['mode'] & 0777) !== 0600) { throw new \RuntimeException('URL migration temporary stream is not private.'); }
                $cursor = null;
                do {
                    $sql = $select_sql; $args = $select_args;
                    if ($cursor !== null) {
                        $sql .= ' AND (' . implode(', ', array_fill(0, count($pk_cols), '%i')) . ') > (' . implode(', ', array_fill(0, count($pk_cols), '%s')) . ')';
                        $args = array_merge($args, $pk_cols, $cursor);
                    }
                    $sql .= ' ORDER BY ' . implode(', ', array_fill(0, count($pk_cols), '%i')) . ' LIMIT %d';
                    $args = array_merge($args, $pk_cols, [50]);
                    $rows = $wpdb->get_results($wpdb->prepare($sql, $args), ARRAY_A); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Query text contains only %i/%s/%d placeholders built for a validated primary key; all values are passed to $wpdb->prepare().
                    if (!is_array($rows) || !empty($wpdb->last_error)) { throw new \RuntimeException('Cannot read database rows for URL migration.'); }
                    foreach ($rows as $row) {
                        $record = base64_encode(serialize($row)) . "\n";
                        $offset = 0; $bytes = strlen($record);
                        while ($offset < $bytes) {
                            $written = fwrite($spool, substr($record, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Writes rows to a private (0600) temporary spool stream during URL migration; WP_Filesystem has no stream API.
                            if ($written === false || $written === 0) { throw new \RuntimeException('Cannot persist URL migration row.'); }
                            $offset += $written;
                        }
                    }
                    if ($rows) {
                        $last = end($rows); $next = [];
                        foreach ($pk_cols as $pk) {
                            if (!isset($last[$pk])) { throw new \RuntimeException('Invalid URL migration primary key.'); }
                            $next[] = $last[$pk];
                        }
                        if ($cursor !== null && $next === $cursor) { throw new \RuntimeException('URL migration cursor did not advance.'); }
                        $cursor = $next;
                    }
                    $more = count($rows) === 50;
                    unset($rows, $row, $last, $record);
                } while ($more);
                if (!fflush($spool) || !rewind($spool)) { throw new \RuntimeException('Cannot rewind URL migration temporary stream.'); }

            while (($record = fgets($spool)) !== false) {
                self::keep_maintenance_alive();
                $payload = base64_decode(rtrim($record, "\n"), true);
                $row = $payload === false ? false : @unserialize($payload, ['allowed_classes' => false]);
                if (!is_array($row)) { throw new \RuntimeException('Invalid URL migration temporary record.'); }
                $updates = [];
                $where = [];
                foreach ($pk_cols as $pk) {
                    $where[$pk] = $row[$pk];
                }

                foreach ($text_cols as $tc) {
                    $val = $row[$tc];
                    if (!is_string($val) || strpos($val, $from) === false) {
                        continue;
                    }
                    $new_val = self::replace_serialized_safe($val, $from, $to);
                    if ($new_val !== $val) {
                        $updates[$tc] = $new_val;
                    }
                }

                if (!empty($updates)) {
                    if (false === $wpdb->update($table, $updates, $where)) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Backup and restore must export/import the live database directly (tables, views, triggers, routines, events); results must never come from cache.
                        throw new \RuntimeException(__('Database URL replacement failed. Migration is incomplete.', 'rms-backup'));
                    }
                    $updated_rows++;
                }
            }
            if (!feof($spool)) { throw new \RuntimeException('Cannot read complete URL migration temporary stream.'); }
            } catch (\Throwable $error) { $primary_error = $error; throw $error; }
            finally {
                try { self::close_restore_stream($spool, $primary_error); }
                finally {
                    if (!Local_Paths::delete_file($spool_path) && $primary_error === null) { throw new \RuntimeException('Cannot remove URL migration temporary stream.'); }
                }
            }
        }

        return $updated_rows;
    }

    /**
     * Recursively replaces `$from` with `$to` inside plain strings, serialized PHP structures, and JSON.
     *
     * @param mixed  $data Input value.
     * @param string $from Substring to search for.
     * @param string $to   Replacement string.
     * @return mixed
     */
    public static function replace_serialized_safe($data, $from, $to) {
        if (is_string($data)) {
            if (strpos($data, $from) === false) {
                return $data;
            }

            return Serialized_Rewriter::replace($data, $from, $to);
        }

        if (is_array($data)) {
            $new_array = [];
            foreach ($data as $key => $val) {
                $new_key = is_string($key) ? str_replace($from, $to, $key) : $key;
                $new_array[$new_key] = self::replace_serialized_safe($val, $from, $to);
            }
            return $new_array;
        }

        if (is_object($data) && !($data instanceof \__PHP_Incomplete_Class)) {
            $props = get_object_vars($data);
            foreach ($props as $prop => $val) {
                $data->$prop = self::replace_serialized_safe($val, $from, $to);
            }
            return $data;
        }

        return $data;
    }

    /**
     * Inspects local `backup_part*.zip` files inside `$target_dir` and reconstructs or updates `manifest.json`.
     *
     * @param string $backup_id         Backup identifier.
     * @param string $target_dir        Local directory containing `backup_part*.zip`.
     * @param array  $existing_manifest Optional pre-existing manifest array.
     * @param string $source_label      Optional suffix such as 'Uploaded' or 'Imported'.
     * @return array Reconstructed manifest array.
     * @throws \RuntimeException If parts are invalid or contain no recognizable backup payload.
     */
    public static function reconstruct_manifest_from_parts($backup_id, $target_dir, array $existing_manifest = [], $source_label = '', ?array $inventory = null) {
        if (!class_exists('\\ZipArchive')) {
            throw new \RuntimeException(__('PHP ZipArchive extension is required.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        // Import may assign a new ID, but must not discard the original inventory or hashes.
        $source_id = $existing_manifest['id'] ?? $backup_id;
        if (!is_string($source_id)) { throw new \RuntimeException('Invalid source backup ID.'); }
        self::validate_manifest($existing_manifest, $source_id);
        if (isset($existing_manifest['type']) && !is_string($existing_manifest['type'])) { throw new \RuntimeException('Invalid imported type label.'); }

        $parts = glob($target_dir . '/backup_part*.zip') ?: [];
        if ($inventory !== null) {
            $parts = [];
            foreach ($inventory as $name) {
                if (!is_string($name) || !preg_match('/^backup_part\d+\.zip$/D', $name)) {
                    throw new \RuntimeException('Manifest-less reconstruction requires plain ZIP parts. Supply the original manifest for encrypted archives.');
                }
                $parts[] = Local_Paths::resolve($target_dir, $name);
            }
        }
        natsort($parts);
        $parts = array_values($parts);

        if (empty($parts)) {
            throw new \RuntimeException(__('No backup_part*.zip archives found in directory.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        $actual_names = []; $seen = [];
        foreach ($parts as $path) {
            $name = basename($path);
            if (!preg_match('/^backup_part\d+\.zip$/D', $name) || isset($seen[$name]) || is_link($path) || !is_file($path) || !is_readable($path)) {
                throw new \RuntimeException('Invalid, duplicate or unreadable import part.');
            }
            $seen[$name] = true; $actual_names[] = $name;
        }
        $declared = $existing_manifest['parts'] ?? [];
        if (!$declared && !empty($existing_manifest['part_sha256'])) { $declared = array_keys($existing_manifest['part_sha256']); }
        if ($declared) {
            if (array_diff($declared, $actual_names) || array_diff($actual_names, $declared)) {
                throw new \RuntimeException('Imported files do not match the original archive inventory.');
            }
        } else {
            foreach ($actual_names as $index => $name) {
                if ($name !== 'backup_part' . ($index + 1) . '.zip') { throw new \RuntimeException('Manifest-less import parts must be consecutive starting at part 1.'); }
            }
        }

        $has_db = false;
        $has_sqlite = false;
        $has_files = false;
        $is_incremental = !empty($existing_manifest['incremental']);
        $sqlite_stores = !empty($existing_manifest['sqlite_stores']) && is_array($existing_manifest['sqlite_stores'])
            ? $existing_manifest['sqlite_stores']
            : [];
        $size_bytes = 0;
        $sqlite_skipped = is_array($existing_manifest['sqlite_skipped'] ?? null) ? $existing_manifest['sqlite_skipped'] : [];
        $part_names = [];
        $part_sha256 = [];
        $layout_files = []; $layout_directories = []; $layout_deletions = [];

        foreach ($parts as $part_path) {
            $base = basename($part_path);
            $part_names[] = $base;
            clearstatcache(true, $part_path);
            $part_size = filesize($part_path); $part_hash = hash_file('sha256', $part_path);
            if (!is_int($part_size) || $part_size < 1 || !is_string($part_hash)) { throw new \RuntimeException('Cannot inspect imported part bytes.'); }
            if (isset($existing_manifest['part_sha256'][$base]) && !hash_equals(strtolower($existing_manifest['part_sha256'][$base]), $part_hash)) {
                throw new \RuntimeException('Imported part does not match the original SHA-256 checksum.');
            }
            $size_bytes += $part_size; $part_sha256[$base] = $part_hash;

            $zip = new \ZipArchive();
            if ($zip->open($part_path, \ZipArchive::CHECKCONS) !== true) {
                throw new \RuntimeException(sprintf(/* translators: Archive filename. */ __('File "%s" is not a valid ZIP archive.', 'rms-backup'), $base)); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
            }

            try {
            self::verify_part_layout($zip, $layout_files, $layout_directories, $layout_deletions);
            if ($zip->locateName('database.sql') !== false) {
                $has_db = true;
            }
            if ($zip->locateName('incremental-manifest.json') !== false) {
                $is_incremental = true;
                $has_files = true; // A deletion-only or no-op incremental is still a file restore plan.
                $portable = Local_Paths::read_zip_json($zip, 'incremental-manifest.json');
                foreach (['base_backup_id', 'is_initial_baseline'] as $field) {
                    if (!array_key_exists($field, $portable)) { continue; }
                    $value = $portable[$field];
                    if (($field === 'base_backup_id' && (!is_string($value) || ($value !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/D', $value))))
                        || ($field === 'is_initial_baseline' && !is_bool($value))) { throw new \RuntimeException('Invalid portable incremental dependency metadata.'); }
                    if (array_key_exists($field, $existing_manifest) && $existing_manifest[$field] !== $value) { throw new \RuntimeException('Conflicting root and portable incremental dependency metadata.'); }
                    $existing_manifest[$field] = $value;
                }
            }
            if ($zip->locateName('sqlite/sqlite-manifest.json') !== false) {
                $sm = Local_Paths::read_zip_json($zip, 'sqlite/sqlite-manifest.json');
                if (is_array($sm) && !empty($sm['stores']) && is_array($sm['stores'])) {
                    $has_sqlite = true;
                    $sqlite_stores = array_values(array_unique(array_merge($sqlite_stores, array_keys($sm['stores']))));
                }
                if (is_array($sm) && !empty($sm['skipped_stores']) && is_array($sm['skipped_stores'])) {
                    foreach ($sm['skipped_stores'] as $store_id => $reason) {
                        if (!is_string($store_id) || !preg_match('/^[A-Za-z0-9_.-]{1,191}$/D', $store_id) || !in_array($reason, ['source_unavailable','snapshot_failed','integrity_failed'], true)) {
                            throw new \RuntimeException('Invalid SQLite skipped-store metadata.');
                        }
                        $sqlite_skipped[$store_id] = $reason;
                    }
                }
            }

            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (!is_string($name)) { throw new \RuntimeException('Cannot enumerate imported archive entries.'); }
                if (substr($name, -1) !== '/' && $name !== 'database.sql' && $name !== 'incremental-manifest.json' && $name !== 'manifest.json' && strpos($name, 'sqlite/') !== 0) {
                    $has_files = true;
                    break;
                }
            }
            } finally {
                if (!$zip->close()) { throw new \RuntimeException('Cannot close imported archive after inspection.'); }
            }
        }

        if (!$has_db && !$has_sqlite && !$has_files) {
            throw new \RuntimeException(__('The ZIP archive does not contain any recognizable WordPress backup data.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        if (!empty($existing_manifest['type'])) {
            $type_label = (string) $existing_manifest['type'];
        } else {
            if ($has_db && $has_files) {
                $type_label = $is_incremental ? __('Incremental', 'rms-backup') : __('Full', 'rms-backup');
            } elseif ($has_db) {
                $type_label = __('Database Only', 'rms-backup');
            } elseif ($has_files) {
                $type_label = $is_incremental ? __('Incremental Files', 'rms-backup') : __('Files Only', 'rms-backup');
            } else {
                $type_label = __('SQLite Only', 'rms-backup');
            }

            if (!empty($sqlite_stores) && ($has_db || $has_files)) {
                $type_label .= sprintf(' + SQLite (%d)', count($sqlite_stores));
            } elseif (!empty($sqlite_stores)) {
                $type_label = sprintf(/* translators: Number of SQLite stores. */ __('SQLite Only (%d)', 'rms-backup'), count($sqlite_stores));
            }

            if ($source_label !== '') {
                $type_label .= ' (' . $source_label . ')';
            }
        }

        $manifest = array_merge($existing_manifest, [
            'id' => $backup_id,
            'created_at' => $existing_manifest['created_at'] ?? current_time('mysql'),
            'type' => $type_label,
            'db' => $has_db,
            'files' => $has_files,
            'incremental' => $is_incremental,
            'sqlite_stores' => array_values($sqlite_stores),
            'sqlite_skipped' => $sqlite_skipped,
            'partial' => !empty($existing_manifest['partial']) || !empty($sqlite_skipped),
            'size_bytes' => $size_bytes,
            'parts' => $part_names,
            'part_sha256' => $part_sha256,
            'local_deleted' => false,
        ]);

        if ($manifest['partial'] && !str_contains($manifest['type'], __('(Incomplete SQLite)', 'rms-backup'))) {
            $manifest['type'] .= ' ' . __('(Incomplete SQLite)', 'rms-backup');
        }
        Local_Paths::write_metadata_json($target_dir, 'manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        return $manifest;
    }

    /**
     * Imports a single uploaded external backup `.zip` file into RMS_BACKUP_UPLOAD_DIR and generates its manifest.
     *
     * @param string $uploaded_file_path Path to the uploaded temporary file.
     * @param string $original_filename  Original filename provided by user.
     * @return string Newly registered backup_id.
     * @throws \RuntimeException If the file is not a valid backup ZIP archive.
     */
    public static function import_uploaded_archive($uploaded_file_path, $original_filename = '') {
        return self::import_uploaded_archives([
            [
                'tmp_name' => $uploaded_file_path,
                'name' => $original_filename !== '' ? $original_filename : 'backup_part1.zip',
            ],
        ]);
    }

    /**
     * Imports one or multiple uploaded backup `.zip` part files (and optional `manifest.json`) into a single backup directory.
     *
     * @param array<int, array{tmp_name: string, name: string}> $uploaded_items List of uploaded files.
     * @return string Newly registered backup_id.
     * @throws \RuntimeException If upload validation fails.
     */
    public static function import_uploaded_archives(array $uploaded_items) {
        $lease = 'import_' . bin2hex(random_bytes(8));
        Backup_Engine::acquire_lock($lease);
        try { return self::import_uploaded_archives_locked($uploaded_items); }
        catch (\Throwable $error) { $primary_error = $error; throw $error; }
        finally { Backup_Engine::release_lock($lease, $primary_error ?? null); }
    }

    /** Reserve a fresh directory atomically; cleanup must never own an incumbent archive. */
    private static function create_import_directory(string $backup_id): string {
        // No archive is copied or moved into storage unless its deny rules are confirmed.
        Local_Paths::require_storage_guards(RMS_BACKUP_UPLOAD_DIR);
        $target = Local_Paths::resolve(RMS_BACKUP_UPLOAD_DIR, $backup_id);
        if (!@mkdir($target, 0700)) { throw new \RuntimeException('Cannot reserve a new import directory; existing archives are retained.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Reserves one new private (0700) directory and must fail if it already exists; wp_mkdir_p() succeeds on existing directories.
        try { Local_Paths::write_text($target, 'index.php', "<?php\n// Silence is golden.\n"); }
        catch (\Throwable $e) { Backup_Engine::delete_directory($target); throw $e; }
        return $target;
    }

    /** Validate names, source provenance and collisions before moving any part. */
    private static function import_plan(array $items): array {
        $plan = []; $destinations = []; $sources = []; $counter = 1;
        foreach ($items as $item) {
            if (!is_array($item) || !is_string($item['tmp_name'] ?? null) || !is_string($item['name'] ?? null)) {
                throw new \RuntimeException('Invalid import file specification.');
            }
            $source = $item['tmp_name'];
            clearstatcache(true, $source);
            if (is_link($source) || !is_file($source) || !is_readable($source) || filesize($source) < 1) {
                throw new \RuntimeException('Import source must be a readable regular file.');
            }
            $real_source = realpath($source);
            if ($real_source === false || isset($sources[$real_source])) { throw new \RuntimeException('An import source is duplicated or unavailable.'); }
            $sources[$real_source] = true;
            $name = sanitize_file_name($item['name']);
            if (preg_match('/manifest\\.json$/i', $name)) {
                $destination = 'manifest.json';
                if (Local_Paths::read_json($source) === null) { throw new \RuntimeException('Import manifest is invalid or oversized.'); }
            } else {
                $destination = preg_match('/(backup_part\\d+\\.zip)$/i', $name, $match) ? strtolower($match[1]) : 'backup_part' . $counter . '.zip';
                ++$counter;
            }
            if (isset($destinations[$destination])) { throw new \RuntimeException('Multiple import files resolve to the same archive part.'); }
            $destinations[$destination] = true;
            $plan[] = ['tmp_name' => $source, 'name' => $name, 'destination' => $destination];
        }
        return $plan;
    }

    private static function import_uploaded_archives_locked(array $uploaded_items) {
        if (empty($uploaded_items)) {
            throw new \RuntimeException(__('No backup files were provided for import.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $uploaded_items = self::import_plan($uploaded_items);

        $random_suffix = strtolower(wp_generate_password(8, false, false));
        $backup_id = gmdate('Y-m-d_H-i-s') . '_' . $random_suffix;

        // If the filename encodes an existing backup_id (e.g. wp-backup-2026-10-18_09-00-00_abcd1234-backup_part1.zip), preserve it if free
        foreach ($uploaded_items as $item) {
            $orig = (string) ($item['name'] ?? '');
            if (preg_match('/(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_[a-z0-9]{6,16})?)/', $orig, $m)) {
                $candidate_id = $m[1];
                if (!file_exists(RMS_BACKUP_UPLOAD_DIR . '/' . $candidate_id)) {
                    $backup_id = $candidate_id;
                }
                break;
            }
        }

        $target_dir = self::create_import_directory($backup_id);

        $existing_manifest = [];
        try {
            foreach ($uploaded_items as $item) {
                $tmp_path = (string) ($item['tmp_name'] ?? '');
                $orig_name = sanitize_file_name((string) ($item['name'] ?? ''));

                if ($tmp_path === '' || !is_file($tmp_path) || filesize($tmp_path) === 0) {
                    throw new \RuntimeException(__('Uploaded file is empty or missing.', 'rms-backup'));
                }

                if (strtolower($orig_name) === 'manifest.json' || preg_match('/manifest\.json$/i', $orig_name)) {
                    $decoded = Local_Paths::read_json($tmp_path);
                    if ($decoded === null) { throw new \RuntimeException('Uploaded manifest is invalid or exceeds the supported size.'); }
                    $existing_manifest = $decoded;
                    @Local_Paths::delete_file($tmp_path);
                    continue;
                }

                $dest_name = $item['destination'];

                $target_zip = $target_dir . '/' . $dest_name;
                if (!@rename($tmp_path, $target_zip)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
                    if (!@copy($tmp_path, $target_zip)) {
                        throw new \RuntimeException(__('Failed to move uploaded archive into backup directory.', 'rms-backup'));
                    }
                    @Local_Paths::delete_file($tmp_path);
                }
            }

            $manifest = self::reconstruct_manifest_from_parts($backup_id, $target_dir, $existing_manifest, __('Uploaded', 'rms-backup'));
            Logger::info(sprintf('Imported uploaded backup archive as %s (%s).', $backup_id, size_format((int) ($manifest['size_bytes'] ?? 0))));
            return $backup_id;
        } catch (\Throwable $e) {
            Backup_Engine::delete_directory($target_dir);
            throw new \RuntimeException($e->getMessage(), (int) $e->getCode(), $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }

    /**
     * Imports a backup from a local path on the server filesystem (either a `.zip` file or a directory containing `backup_part*.zip`).
     * Ideal for large backups uploaded via SCP/SFTP/rsync or CLI migration onto a fresh WordPress installation.
     *
     * @param string $source_path Absolute or relative path to a `.zip` file or directory on disk.
     * @return array{id: string, manifest: array}
     * @throws \RuntimeException If path does not exist or is not a valid backup.
     */
    public static function import_local_path($source_path) {
        $lease = 'import_' . bin2hex(random_bytes(8));
        Backup_Engine::acquire_lock($lease);
        try { return self::import_local_path_locked($source_path); }
        catch (\Throwable $error) { $primary_error = $error; throw $error; }
        finally { Backup_Engine::release_lock($lease, $primary_error ?? null); }
    }

    private static function import_local_path_locked($source_path) {
        if (!is_string($source_path) || strpos($source_path, "\0") !== false) { throw new \RuntimeException('Invalid local import path.'); }
        $source_path = trim($source_path);
        if ($source_path === '' || !file_exists($source_path)) {
            throw new \RuntimeException(sprintf(/* translators: Source filesystem path. */ __('Source path "%s" does not exist on the server.', 'rms-backup'), $source_path)); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $real_source = realpath($source_path);
        if ($real_source === false) {
            throw new \RuntimeException(__('Unable to resolve source path.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $random_suffix = strtolower(wp_generate_password(8, false, false));
        $backup_id = gmdate('Y-m-d_H-i-s') . '_' . $random_suffix;

        if (preg_match('/(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_[a-z0-9]{6,16})?)/', basename($real_source), $m)) {
            $candidate_id = $m[1];
            $candidate_dir = RMS_BACKUP_UPLOAD_DIR . '/' . $candidate_id;
            // If source is already inside RMS_BACKUP_UPLOAD_DIR/<id>, reconstruct in place!
            if (is_dir($real_source) && !is_link($candidate_dir) && realpath($candidate_dir) === $real_source) {
                $existing_manifest = [];
                if (is_file($real_source . '/manifest.json')) {
                    $existing_manifest = Local_Paths::read_json($real_source . '/manifest.json');
                    if ($existing_manifest === null) { throw new \RuntimeException('Invalid backup manifest.'); }
                }
                $manifest = self::reconstruct_manifest_from_parts($candidate_id, $real_source, $existing_manifest, __('Imported', 'rms-backup'));
                return ['id' => $candidate_id, 'manifest' => $manifest];
            }
            if (!file_exists($candidate_dir)) {
                $backup_id = $candidate_id;
            }
        }

        $target_dir = self::create_import_directory($backup_id);

        $existing_manifest = [];

        try {
            if (is_file($real_source)) {
                if (!@copy($real_source, $target_dir . '/backup_part1.zip')) {
                    throw new \RuntimeException(__('Failed to copy archive file into backup directory.', 'rms-backup'));
                }
            } elseif (is_dir($real_source)) {
                if (is_file($real_source . '/manifest.json')) {
                    $existing_manifest = Local_Paths::read_json($real_source . '/manifest.json');
                    if ($existing_manifest === null) { throw new \RuntimeException('Invalid backup manifest.'); }
                }
                $zip_files = glob($real_source . '/*.zip') ?: [];
                natsort($zip_files);
                $zip_files = array_values($zip_files);
                if (empty($zip_files)) {
                    throw new \RuntimeException(__('No .zip files found in the specified directory.', 'rms-backup'));
                }
                $items = [];
                foreach ($zip_files as $zf) {
                    $items[] = ['tmp_name' => $zf, 'name' => basename($zf)];
                }
                foreach (self::import_plan($items) as $item) {
                    $zf = $item['tmp_name']; $base = basename($zf); $dest_name = $item['destination'];
                    if (!@copy($zf, $target_dir . '/' . $dest_name)) {
                        throw new \RuntimeException(sprintf(/* translators: Source filename. */ __('Failed to copy "%s" into backup directory.', 'rms-backup'), $base));
                    }
                }
            } else {
                throw new \RuntimeException(__('Source path must be a .zip file or a directory.', 'rms-backup'));
            }

            $manifest = self::reconstruct_manifest_from_parts($backup_id, $target_dir, $existing_manifest, __('Imported', 'rms-backup'));
            Logger::info(sprintf('Imported local backup from %s as %s (%s).', $real_source, $backup_id, size_format((int) ($manifest['size_bytes'] ?? 0))));
            return [
                'id' => $backup_id,
                'manifest' => $manifest,
            ];
        } catch (\Throwable $e) {
            Backup_Engine::delete_directory($target_dir);
            throw new \RuntimeException($e->getMessage(), (int) $e->getCode(), $e); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
    }
}
