<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }
class Admin_UI {
    public function __construct() {
        add_action(self::management_capability() === 'manage_network_options' ? 'network_admin_menu' : 'admin_menu', function () {
            if (self::management_capability() === 'manage_network_options') {
                add_menu_page('RMS Backup','RMS Backup',self::management_capability(),'rms-backup',[$this,'page'],'dashicons-shield-alt');
            } else { add_management_page('RMS Backup','RMS Backup',self::management_capability(),'rms-backup',[$this,'page']); }
        });
        add_action('admin_enqueue_scripts', function ($hook) {
            if (!in_array($hook, ['tools_page_rms-backup', 'toplevel_page_rms-backup'], true)) { return; }
            wp_enqueue_style('rms-backup-lite',RMS_BACKUP_URL.'assets/lite.css',[],RMS_BACKUP_VERSION);
            wp_enqueue_script('rms-backup-lite',RMS_BACKUP_URL.'assets/lite.js',[],RMS_BACKUP_VERSION,true);
            wp_localize_script('rms-backup-lite','rmsBackup',[
                'url'=>admin_url('admin-ajax.php'),'nonce'=>wp_create_nonce('rms_backup_nonce'),
                'confirm'=>__('Restore this archive? Existing site data will be replaced. A safety snapshot is created first. If restoration fails, some components may already be changed; recovery requires a separate action.','rms-backup'),
                'i18n'=>[
                    'failed'=>__('Operation failed.','rms-backup'),
                    'working'=>__('Working…','rms-backup'),
                    'completed'=>__('Completed','rms-backup'),
                    'cancelled'=>__('Restore cancelled.','rms-backup'),
                    'incrementalUnknown'=>__('File dependency metadata is unavailable. This action applies only the selected archive.','rms-backup'),
                    'incomplete'=>__('Backup incomplete','rms-backup'),
                    'chooseFiles'=>__('Choose archive parts and manifest.json.','rms-backup'),
                    'backup'=>__('Backup','rms-backup'),
                    'size'=>__('Size','rms-backup'),
                    'download'=>__('Download','rms-backup'),
                    'networkError'=>__('The server response could not be read. Check archive status before retrying.','rms-backup'),
                    'noFiles'=>__('No files selected.','rms-backup'),
                ],
            ]);
        });
        foreach (['start_backup','step_backup','restore_backup','upload_backup','import_local_path','get_backups','delete_backup','get_logs','clear_logs','download_part','verify_backup','get_restore_details','get_restore_status'] as $action) {
            add_action('wp_ajax_wpbp_'.$action,[$this,'ajax_'.$action]);
        }
    }
    public function page() {
        if (!current_user_can(self::management_capability())) { return; }
        echo '<div class="wrap rms-backup-lite"><h1>RMS Backup</h1><p>'.esc_html__('Manual local backups with archive verification and safe recovery.','rms-backup').'</p>';
        echo '<p><label for="rms-backup-scope">'.esc_html__('Backup scope','rms-backup').'</label> <select id="rms-backup-scope">';
        foreach (['full'=>__('Full site','rms-backup'),'only-db'=>'MySQL','only-sqlite'=>'SQLite','db-sqlite'=>'MySQL + SQLite','only-files'=>__('Files','rms-backup'),'incremental'=>__('Incremental','rms-backup')] as $value=>$label) { echo '<option value="'.esc_attr($value).'">'.esc_html($label).'</option>'; }
        echo '</select> <button type="button" class="button button-primary" id="rms-backup-start">'.esc_html__('Create backup','rms-backup').'</button></p>';
        echo '<p id="rms-backup-upload-label">'.esc_html__('Import local ZIP parts and manifest.json','rms-backup').'</p>';
        echo '<p><input type="file" id="rms-backup-upload" accept=".zip,.json" multiple hidden aria-labelledby="rms-backup-upload-label" /> <button type="button" class="button" id="rms-backup-choose-files">'.esc_html__('Choose files','rms-backup').'</button> <button type="button" class="button" id="rms-backup-import">'.esc_html__('Upload','rms-backup').'</button></p>';
        echo '<p id="rms-backup-selected-files" class="description" aria-live="polite">'.esc_html__('No files selected.','rms-backup').'</p>';
        echo '<p><label for="rms-backup-id">'.esc_html__('Backup ID','rms-backup').'</label> <input class="regular-text" id="rms-backup-id" type="text" autocomplete="off" spellcheck="false" /></p>';
        echo '<p><label for="rms-backup-passphrase">'.esc_html__('Passphrase (encrypted archives only)','rms-backup').'</label> <input class="regular-text" id="rms-backup-passphrase" type="password" autocomplete="new-password" spellcheck="false" /></p>';
        echo '<p><button type="button" class="button" id="rms-backup-list">'.esc_html__('List archives','rms-backup').'</button> <button type="button" class="button" id="rms-backup-verify">'.esc_html__('Verify archive','rms-backup').'</button> <button type="button" class="button" id="rms-backup-restore">'.esc_html__('Restore archive','rms-backup').'</button></p>';
        echo '<div id="rms-backup-message" role="status" aria-live="polite"></div><pre id="rms-backup-output"></pre><p><a href="https://profiles.wordpress.org/rmsds/">'.esc_html__('More plugins by RMS Digital Services','rms-backup').'</a></p></div>';
    }
    /** Full installation/filesystem backups require network authority on multisite. */
    private static function management_capability(): string {
        return function_exists('is_multisite') && is_multisite() ? 'manage_network_options' : 'manage_options';
    }
/**
     * Validates a backup directory ID format (supports both legacy and randomized IDs).
     *
     * @param string $id Backup ID to validate.
     * @return bool
     */
    private function is_valid_backup_id($id) {
        return (bool) preg_match('/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_[a-z0-9]{6,16})?$/', $id);
    }
/** Parse an opaque value only after the caller has authorized the request. */
    private function request_passphrase($value): ?string {
        try {
            return Admin_Input::passphrase($value);
        } catch (\InvalidArgumentException $e) {
            wp_send_json_error($e->getMessage(), 400);
            return null;
        }
    }
/**
     * AJAX handler to initialize a step-by-step backup job (supports selective and incremental scope overrides).
     */
    public function ajax_start_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $scope = isset($_POST['scope']) ? sanitize_key(wp_unslash($_POST['scope'])) : 'default';
        $overrides = Backup_Engine::resolve_scope_overrides($scope);

        $engine = new Backup_Engine(null, $overrides);
        try {
            $job_status = $engine->init_step_job();
            wp_send_json_success($job_status);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to process the next step of an active backup job.
     */
    public function ajax_step_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $job_id = isset($_POST['job_id']) ? sanitize_text_field(wp_unslash($_POST['job_id'])) : '';
        if (!$this->is_valid_backup_id($job_id)) {
            wp_send_json_error(__('Invalid Backup Job ID.', 'rms-backup'));
        }

        $engine = new Backup_Engine($job_id);
        try {
            $status = $engine->run_step_job();
            wp_send_json_success($status);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to restore a backup by ID (supports cloud pull, selective components, and serialized-safe URL migration).
     */
    public function ajax_restore_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $id = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
        if (!$this->is_valid_backup_id($id)) {
            wp_send_json_error(__('Invalid Backup ID format.', 'rms-backup'));
        }

        $search = isset($_POST['search']) ? sanitize_text_field(wp_unslash($_POST['search'])) : '';
        $replace = isset($_POST['replace']) ? sanitize_text_field(wp_unslash($_POST['replace'])) : '';
        $auto_migrate = !isset($_POST['auto_migrate_url']) || !empty($_POST['auto_migrate_url']);

        $restore_db = !isset($_POST['restore_db']) || !empty($_POST['restore_db']);
        $restore_sqlite = !isset($_POST['restore_sqlite']) || !empty($_POST['restore_sqlite']);
        $restore_files = !isset($_POST['restore_files']) || !empty($_POST['restore_files']);
        $apply_deletions = !empty($_POST['apply_deletions']);
        $skip_safety_snapshot = !empty($_POST['skip_safety_snapshot']);
        $accept_large_risk = !empty($_POST['accept_large_risk']);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Shared validator preserves opaque password bytes and removes WordPress slashes.
        $passphrase = $this->request_passphrase($_POST['passphrase'] ?? null);

        $details = null;
        try {
            $details = Restore_Engine::get_archive_details($id, $passphrase);
        } catch (\InvalidArgumentException $e) {
            wp_send_json_error($e->getMessage());
        } catch (\Throwable $e) {
            // Inspection/cleanup failure must not bypass the size-risk gate.
            wp_send_json_error($e->getMessage());
        }

        if ($details && ($details['tier'] ?? '') === 'danger' && !$accept_large_risk) {
            wp_send_json_error(sprintf(/* translators: Archive-size risk warning. */ __('Restore blocked: %s', 'rms-backup'), $details['warning_text'] ?? __('Explicitly acknowledge the archive-size risk or use WP-CLI.', 'rms-backup')));
        }

        try {
            $restore_engine = new Restore_Engine($id, ['passphrase' => $passphrase]);
            $result = $restore_engine->restore([
                'search' => $search,
                'replace' => $replace,
                'auto_migrate_url' => $auto_migrate,
                'restore_db' => $restore_db,
                'restore_sqlite' => $restore_sqlite,
                'restore_files' => $restore_files,
                'apply_deletions' => $apply_deletions,
                'skip_safety_snapshot' => $skip_safety_snapshot,
                'passphrase' => $passphrase,
            ]);
            wp_send_json_success($result);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to upload and import one or multiple external backup `.zip` (and optional `manifest.json`) files.
     */
    public function ajax_upload_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        try {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Typed multipart schema, provenance and size are validated before any file mutation.
            $items = Admin_Input::uploaded_files($_FILES['backup_zip'] ?? null);
        } catch (\InvalidArgumentException $e) {
            wp_send_json_error($e->getMessage(), 400);
            return;
        }

        try {
            $backup_id = Restore_Engine::import_uploaded_archives($items);
            wp_send_json_success([
                'id' => $backup_id,
                'message' => sprintf(/* translators: Backup identifier. */ __('Backup "%s" uploaded and verified successfully!', 'rms-backup'), $backup_id),
            ]);
        } catch (\Throwable $e) {
            foreach ($items as $it) {
                if (!empty($it['tmp_name']) && is_file($it['tmp_name'])) {
                    @Local_Paths::delete_file($it['tmp_name']);
                }
            }
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to import a backup archive or folder from a path on the local server disk.
     */
    public function ajax_import_local_path() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        try {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Typed opaque path validator preserves filesystem bytes and removes WP slashes.
            $path = Admin_Input::local_path($_POST['path'] ?? null);
        } catch (\InvalidArgumentException $e) {
            wp_send_json_error($e->getMessage(), 400);
            return;
        }

        try {
            $res = Restore_Engine::import_local_path($path);
            wp_send_json_success([
                'id' => $res['id'],
                'message' => sprintf(
                    /* translators: 1: backup identifier; 2: formatted size. */ __('Imported backup "%1$s" (%2$s) successfully!', 'rms-backup'),
                    $res['id'],
                    size_format((int) ($res['manifest']['size_bytes'] ?? 0))
                ),
            ]);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to fetch the list of existing backups and total storage statistics.
     */
    public function ajax_get_backups() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $backups = [];
        $total_bytes = 0;

        if (file_exists(RMS_BACKUP_UPLOAD_DIR)) {
            $dirs = array_filter(glob(RMS_BACKUP_UPLOAD_DIR . '/*') ?: [], 'is_dir');
            foreach ($dirs as $dir) {
                if (is_link($dir)) { continue; }
                $id = basename($dir);
                if (!$this->is_valid_backup_id($id)) {
                    continue;
                }

                // Skip incomplete active job directories
                if (file_exists($dir . '/job.json')) {
                    continue;
                }

                $parts = Restore_Engine::get_backup_parts($dir);

                $size = 0;
                $part_names = [];
                $is_encrypted = false;
                foreach ($parts as $part) {
                    $size += (int) @filesize($part);
                    $part_names[] = basename($part);
                    if (Archive_Crypto::is_encrypted_file($part)) {
                        $is_encrypted = true;
                    }
                }
                $total_bytes += $size;

                $type = __('Full', 'rms-backup');
                $date_str = gmdate('Y-m-d H:i:s', (int) @filemtime($dir));
                $storages = !empty($part_names) ? ['Local'] : [];
                $manifest_size = $size;
                $manifest_parts_count = count($part_names);
                $has_remote_ok = false;

                $manifest_file = $dir . '/manifest.json';
                if (file_exists($manifest_file)) {
                    $manifest = Local_Paths::read_json($manifest_file);
                    if (is_array($manifest)) {
                        if (!empty($manifest['encrypted'])) {
                            $is_encrypted = true;
                        }
                        if (!empty($manifest['type']) && is_string($manifest['type'])) {
                            $type = $manifest['type'];
                        }
                        if (!empty($manifest['created_at']) && is_string($manifest['created_at'])) {
                            $date_str = $manifest['created_at'];
                        }
                        if ($manifest_size === 0 && !empty($manifest['size_bytes'])) {
                            $manifest_size = (int) $manifest['size_bytes'];
                        }
                        if ($manifest_parts_count === 0 && !empty($manifest['parts']) && is_array($manifest['parts'])) {
                            $manifest_parts_count = count($manifest['parts']);
                        }
                        if (!empty($manifest['remote']) && is_array($manifest['remote'])) {
                            foreach ($manifest['remote'] as $provider => $ok) {
                                $storages[] = $ok ? $provider : ($provider . ' (Failed)');
                                if ($ok) {
                                    $has_remote_ok = true;
                                }
                            }
                        }
                    }
                }

                if (empty($storages)) {
                    $storages[] = 'Local';
                }

                $backups[] = [
                    'id' => $id,
                    'date' => $date_str,
                    'size' => size_format($manifest_size),
                    'size_bytes' => $manifest_size,
                    'parts' => $manifest_parts_count,
                    'part_files' => $part_names,
                    'can_restore' => !empty($part_names) || $has_remote_ok,
                    'type' => $type,
                    'storage' => implode(', ', $storages),
                    'encrypted' => $is_encrypted,
                ];
            }
        }
        
        usort($backups, function ($a, $b) {
            return strcmp($b['id'], $a['id']);
        });

        wp_send_json_success([
            'backups' => $backups,
            'total_size' => size_format($total_bytes),
            'total_bytes' => $total_bytes,
        ]);
    }
/**
     * AJAX handler to delete a specific backup locally and remotely.
     */
    public function ajax_delete_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');
        
        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $id = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
        
        if (!$this->is_valid_backup_id($id)) {
            wp_send_json_error(__('Invalid Backup ID format', 'rms-backup'));
        }

        try {
            Backup_Engine::delete_backup($id);
        } catch (\Throwable $e) {
            $status = in_array($e->getCode(), [400, 404, 409, 500, 502], true) ? $e->getCode() : 500;
            wp_send_json_error($e->getMessage(), $status);
            return;
        }
        wp_send_json_success();
    }
/**
     * AJAX handler to retrieve recent log lines.
     */
    public function ajax_get_logs() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        wp_send_json_success(Logger::get_logs());
    }
/**
     * AJAX handler to clear the log file.
     */
    public function ajax_clear_logs() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        if (!Logger::clear()) {
            wp_send_json_error(__('Cannot clear the log file.', 'rms-backup'), 500);
            return;
        }
        wp_send_json_success();
    }
/**
     * AJAX handler to download a specific ZIP archive part securely.
     */
    public function ajax_download_part() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_die(esc_html__('Unauthorized', 'rms-backup'), '', ['response' => 403]);
        }

        if ((isset($_GET['id']) && !is_string($_GET['id'])) || (isset($_GET['part']) && !is_string($_GET['part']))) {
            wp_die(esc_html__('Invalid backup or part identifier.', 'rms-backup'), '', ['response' => 400]);
            return;
        }
        $id = isset($_GET['id']) ? sanitize_text_field(wp_unslash($_GET['id'])) : '';
        $part = isset($_GET['part']) ? sanitize_file_name(wp_unslash($_GET['part'])) : '';

        if (!$this->is_valid_backup_id($id) || !preg_match('/^(backup_part\d+\.zip(\.enc)?|manifest\.json)$/', $part)) {
            wp_die(esc_html__('Invalid backup or part identifier.', 'rms-backup'), '', ['response' => 400]);
        }

        try {
            $download = Local_Paths::open_read(RMS_BACKUP_UPLOAD_DIR, $id . '/' . $part);
        } catch (\Throwable $e) {
            wp_die(esc_html__('Backup archive part not found.', 'rms-backup'), '', ['response' => 404]);
            return;
        }

        $download_name = 'wp-backup-' . $id . '-' . $part;
        $is_enc = substr($part, -4) === '.enc';

        nocache_headers();
        header('Content-Description: File Transfer');
        header('Content-Type: ' . ('manifest.json' === $part ? 'application/json' : ($is_enc ? 'application/octet-stream' : 'application/zip')));
        header('Content-Disposition: attachment; filename="' . $download_name . '"');
        header('Content-Length: ' . (string) $download['size']);

        if (ob_get_level()) {
            @ob_end_clean();
        }

        try {
            $sent = fpassthru($download['stream']);
            if ($sent === false || $sent !== $download['size']) { Logger::error('Archive download transfer was incomplete.'); }
        } finally { fclose($download['stream']); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the archive download stream opened before headers by Local_Paths::open_read().
        exit;
    }
/**
     * AJAX handler to verify a backup archive before restore.
     */
    public function ajax_verify_backup() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $id = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Shared validator preserves opaque password bytes and removes WordPress slashes.
        $passphrase = $this->request_passphrase($_POST['passphrase'] ?? null);
        if (!$this->is_valid_backup_id($id)) {
            wp_send_json_error(__('Invalid Backup ID format.', 'rms-backup'));
        }

        try {
            $report = Restore_Engine::verify_backup($id, true, ['passphrase' => $passphrase]);
            wp_send_json_success($report);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to fetch backup archive details and size tier for restore modal.
     */
    public function ajax_get_restore_details() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $id = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Shared validator preserves opaque password bytes and removes WordPress slashes.
        $passphrase = $this->request_passphrase($_POST['passphrase'] ?? null);
        if (!$this->is_valid_backup_id($id)) {
            wp_send_json_error(__('Invalid Backup ID format.', 'rms-backup'));
        }

        try {
            $details = Restore_Engine::get_archive_details($id, $passphrase);
            wp_send_json_success($details);
        } catch (\Throwable $e) {
            wp_send_json_error($e->getMessage());
        }
    }
/**
     * AJAX handler to poll current restore progress phase and timestamp.
     */
    public function ajax_get_restore_status() {
        check_ajax_referer('rms_backup_nonce', 'nonce');

        if (!current_user_can(self::management_capability())) {
            wp_send_json_error(__('Unauthorized', 'rms-backup'), 403);
        }

        $status = Restore_Engine::get_status();
        wp_send_json_success($status);
    }

}
