<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Background maintenance, not an automatic backup schedule. */
final class Legacy_Migration {
    public const HOOK = 'rms_backup_legacy_migration';

    public static function register(): void {
        add_action(self::HOOK, [self::class, 'run']);
        add_action('admin_init', [self::class, 'discover']);
        add_action('admin_notices', [self::class, 'notice']);
        add_action('network_admin_notices', [self::class, 'notice']);
        add_action('admin_post_wpbp_retry_legacy', [self::class, 'request_retry']);
    }

    private static function capability(): string {
        return is_multisite() ? 'manage_network_options' : 'manage_options';
    }

    private static function key(): string {
        return 'rms_backup_legacy_' . substr(hash('sha256', Storage_Locator::legacy_directory()), 0, 24);
    }

    public static function status(): array {
        $state = get_option(self::key(), []);
        return is_array($state) ? $state : [];
    }

    private static function save(array $state): void {
        $state['updated_at'] = time();
        update_option(self::key(), $state, false);
    }

    private static function schedule(): bool {
        if (wp_next_scheduled(self::HOOK)) { return true; }
        return wp_schedule_single_event(time() + 60, self::HOOK) === true;
    }

    /** Admin-only discovery: no directory traversal, hashes or copies. */
    public static function discover(): void {
        if (!current_user_can(self::capability())) { return; }
        $state = self::status();
        if (in_array($state['status'] ?? '', ['blocked', 'schedule_failed'], true)) { return; }
        if (in_array($state['status'] ?? '', ['queued', 'running', 'waiting'], true)) {
            if (!self::schedule()) { self::save(['status' => 'schedule_failed']); }
            return;
        }
        $directory = Storage_Locator::legacy_directory();
        if (is_dir($directory) && !is_link($directory)) { self::enqueue(); }
    }

    /** Queue only; even explicit retries never copy in a user request. */
    public static function enqueue(): array {
        $state = self::status();
        if (in_array($state['status'] ?? '', ['queued', 'running', 'waiting'], true)) {
            if (!self::schedule()) { self::save(['status' => 'schedule_failed']); }
            return self::status();
        }
        self::save(['status' => self::schedule() ? 'queued' : 'schedule_failed']);
        return self::status();
    }

    public static function run(): void {
        $state = self::status();
        if (!in_array($state['status'] ?? '', ['queued', 'running', 'waiting'], true)) { return; }
        // Recovery event survives fatal/OOM; the shared OS/logical lease prevents overlap.
        if (!self::schedule()) { self::save(['status' => 'schedule_failed']); return; }
        $owner = 'legacy-' . bin2hex(random_bytes(8));
        try {
            Backup_Engine::acquire_lock($owner);
        } catch (\Throwable $error) {
            self::save(['status' => 'waiting']);
            return;
        }
        try {
            self::save(['status' => 'running']);
            $summary = Storage_Locator::migrate_legacy_backups(1);
            $errors = array_slice((array) ($summary['errors'] ?? []), 0, 10);
            $errors = array_map(static function ($message) { return substr((string) $message, 0, 512); }, $errors);
            $status = !empty($summary['failed_count']) ? 'blocked' : (!empty($summary['pending']) ? 'queued' : 'complete');
            self::save(['status' => $status, 'errors' => $errors]);
            if ($status !== 'queued') { wp_clear_scheduled_hook(self::HOOK); }
        } catch (\Throwable $error) {
            $primary_error = $error;
            self::save(['status' => 'blocked', 'errors' => [substr($error->getMessage(), 0, 512)]]);
            wp_clear_scheduled_hook(self::HOOK);
        } finally {
            Backup_Engine::release_lock($owner, $primary_error ?? null);
        }
    }

    private static function page_url(): string {
        $lite = is_file(RMS_BACKUP_PATH . 'rms-backup.php');
        $page = $lite ? 'rms-backup' : 'rms-backup';
        return is_multisite() ? network_admin_url('admin.php?page=' . $page) : admin_url(($lite ? 'tools.php' : 'admin.php') . '?page=' . $page);
    }

    public static function request_retry(): void {
        if (!current_user_can(self::capability())) { wp_die(esc_html__('You cannot manage backups.', 'rms-backup'), '', ['response' => 403]); }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict POST allowlist below; text sanitization could turn malformed methods into POST.
        $method = wp_unslash($_SERVER['REQUEST_METHOD'] ?? '');
        if ($method !== 'POST') { wp_die(esc_html__('Use the retry form to queue migration.', 'rms-backup'), '', ['response' => 405]); }
        check_admin_referer('wpbp_retry_legacy');
        self::enqueue();
        wp_safe_redirect(self::page_url());
        exit;
    }

    /** Native WP notice/form, scoped to this plugin; never reflect raw diagnostic HTML. */
    public static function notice(): void {
        if (!current_user_can(self::capability())) { return; }
        $screen = get_current_screen();
        if (!$screen || !in_array($screen->id, ['toplevel_page_rms-backup', 'toplevel_page_rms-backup-network', 'tools_page_rms-backup', 'toplevel_page_rms-backup', 'toplevel_page_rms-backup-network'], true)) { return; }
        $state = self::status(); $status = $state['status'] ?? '';
        if ($status === '' || $status === 'complete') { return; }
        $blocked = in_array($status, ['blocked', 'schedule_failed'], true);
        echo '<div class="notice ' . ($blocked ? 'notice-warning' : 'notice-info') . '"><p>';
        echo esc_html($blocked ? __('Legacy backup migration is incomplete. Existing archives are retained. Resolve conflicting files or permissions, then retry.', 'rms-backup') : __('Legacy backup migration is queued in the background. Waiting for WP-Cron or another backup/restore operation. Original files are retained until verified.', 'rms-backup'));
        echo '</p>';
        if ($blocked) {
            foreach (array_slice((array) ($state['errors'] ?? []), 0, 10) as $message) { echo '<p>' . esc_html((string) $message) . '</p>'; }
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            echo '<input type="hidden" name="action" value="wpbp_retry_legacy">';
            wp_nonce_field('wpbp_retry_legacy');
            submit_button(__('Retry background migration', 'rms-backup'), 'secondary', 'submit', false);
            echo '</form><p>' . esc_html__('If WP-Cron is disabled, run due cron events using your hosting scheduler or WP-CLI.', 'rms-backup') . '</p>';
        }
        echo '</div>';
    }
}
