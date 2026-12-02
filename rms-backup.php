<?php
/**
 * Plugin Name: RMS Backup
 * Description: Manual local WordPress backups, MySQL and SQLite snapshots, verification and safe recovery.
 * Version: 1.5.1
 * Requires at least: 6.2
 * Requires PHP: 8.0
 * Author: RMS Digital Services
 * Author URI: https://profiles.wordpress.org/rmsds/
 * License: GPL-2.0-or-later
 * Text Domain: rms-backup
 */
if (!defined('ABSPATH')) { exit; }
// Editions share engines and settings; never bootstrap both in one request.
$rms_backup_pro_basename = 'wp-backup-pro/wp-backup-pro.php';
$rms_backup_pro_active = in_array($rms_backup_pro_basename, (array) get_option('active_plugins', []), true);
if (is_multisite()) {
    $rms_backup_network_active = (array) get_site_option('active_sitewide_plugins', []);
    $rms_backup_pro_active = $rms_backup_pro_active || isset($rms_backup_network_active[$rms_backup_pro_basename]);
}
if ($rms_backup_pro_active || defined('WP_BACKUP_PRO_VERSION')) {
    return;
}
define('RMS_BACKUP_VERSION', '1.5.1');
define('RMS_BACKUP_PATH', plugin_dir_path(__FILE__));
define('RMS_BACKUP_URL', plugin_dir_url(__FILE__));
define('RMS_BACKUP_BASENAME', plugin_basename(__FILE__));
spl_autoload_register(static function ($class) {
    $prefix = 'RMS_Backup\\';
    if (strpos($class, $prefix) !== 0) { return; }
    $name = substr($class, strlen($prefix));
    if (strpos($name, '\\') !== false) { return; }
    $file = RMS_BACKUP_PATH . 'includes/class-' . strtolower(str_replace('_', '-', $name)) . '.php';
    if (is_file($file)) { require_once $file; }
});
function rms_backup_lite_init() {
    static $booted = false;
    if ($booted) { return; } $booted = true;
    if (!defined('RMS_BACKUP_UPLOAD_DIR')) { define('RMS_BACKUP_UPLOAD_DIR', RMS_Backup\Storage_Locator::get_storage_dir()); }
    if (!defined('RMS_BACKUP_DIR')) { define('RMS_BACKUP_DIR', basename(RMS_BACKUP_UPLOAD_DIR)); }
    // Visitors see a maintenance page while a restore is unfinished.
    RMS_Backup\Restore_Gate::enforce();
    RMS_Backup\Storage_Locator::register_admin_health();
    RMS_Backup\Legacy_Migration::register();
    if (is_admin()) { new RMS_Backup\Admin_UI(); }
    if (defined('WP_CLI') && WP_CLI) {
        WP_CLI::add_command('rms-backup', 'RMS_Backup\\CLI_Command');
        // WP-CLI run as root must not leave backups the site user cannot read.
        register_shutdown_function(['RMS_Backup\\Storage_Locator', 'hand_over_to_site_owner']);
    }
}
if (did_action('init')) { rms_backup_lite_init(); } else { add_action('init', 'rms_backup_lite_init', 0); }
function rms_backup_lite_clear_schedules() {
    wp_clear_scheduled_hook(RMS_Backup\Legacy_Migration::HOOK);
    // Preserve Pro configuration for a later upgrade, but not its runnable events.
    wp_clear_scheduled_hook('wp_backup_pro_cron_hook');
    wp_clear_scheduled_hook('wp_backup_pro_fast_cron_hook');
}
register_activation_hook(__FILE__, static function () {
    rms_backup_lite_clear_schedules();
    rms_backup_lite_init();
    RMS_Backup\Storage_Locator::ensure_directory_permissions(RMS_BACKUP_UPLOAD_DIR);
});
register_deactivation_hook(__FILE__, 'rms_backup_lite_clear_schedules');
