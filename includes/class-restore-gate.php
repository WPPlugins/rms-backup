<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) { exit; }

/**
 * While a restore is unfinished (running, failed or interrupted), visitors get the
 * core maintenance error page. Administrators and the login screen stay reachable,
 * so the site can be recovered. Core's .maintenance file covers the running restore.
 */
final class Restore_Gate {
    public static function enforce(): void {
        add_action('admin_notices', [self::class, 'notice']);
        add_action('network_admin_notices', [self::class, 'notice']);
        if (!self::is_locked() || (defined('WP_CLI') && WP_CLI) || self::is_recovery_request()) { return; }
        nocache_headers();
        if (!headers_sent()) { header('Retry-After: 300'); }
        wp_die(
            esc_html__('This website is being restored from a backup. Please check back in a few minutes.', 'rms-backup'),
            esc_html__('Maintenance', 'rms-backup'),
            ['response' => 503]
        );
    }

    private static function is_locked(): bool {
        $marker = Restore_Engine::get_guard_file_path();
        clearstatcache(true, $marker);
        return is_file($marker);
    }

    private static function capability(): string {
        return is_multisite() ? 'manage_network_options' : 'manage_options';
    }

    private static function is_recovery_request(): bool {
        global $pagenow;
        if ($pagenow === 'wp-login.php' || current_user_can(self::capability())) { return true; }
        // A signed-out administrator opening wp-admin is sent to the login screen by core.
        return is_admin() && !wp_doing_ajax() && $pagenow !== 'admin-post.php' && !is_user_logged_in();
    }

    /** Shown only on this plugin's screen. */
    public static function notice(): void {
        if (!current_user_can(self::capability()) || !self::is_locked()) { return; }
        $screen = get_current_screen();
        if (!$screen || !in_array($screen->id, ['tools_page_rms-backup', 'toplevel_page_rms-backup-network'], true)) { return; }
        $status = Restore_Engine::get_status() ?? [];
        $snapshot = (string) ($status['safety_snapshot_id'] ?? '');
        echo '<div class="notice notice-error"><p>' . esc_html__('A restore did not finish. Visitors see a maintenance page until a restore completes or you end maintenance with: wp rms-backup restore-recover --maintenance-off', 'rms-backup') . '</p>';
        if ($snapshot !== '') {
            /* translators: %s: backup identifier of the safety snapshot. */
            echo '<p>' . esc_html(sprintf(__('Safety snapshot taken before that restore: %s', 'rms-backup'), $snapshot)) . '</p>';
        }
        echo '</div>';
    }
}
