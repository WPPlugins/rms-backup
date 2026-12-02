<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }
/** Local-only edition: no credentials, providers, remote requests or cloud deletion. */
class Storage_Manager {
    public function __construct(?array $settings = null) {}
    /** Local site identifier stored in manifests; no authentication keys or salts are read. */
    public static function get_site_id(): string { return hash('sha256', (string) site_url()); }
    public function has_providers() { return false; }
    public function get_provider_names() { return []; }
    public function upload($path, $id = '') { return []; }
    public function download($id, $name, $target, ?string $expected_sha256 = null) { return false; }
    public function delete_backup($id, $parts = []) {}
    public function is_listing_truncated(): bool { return false; }
    public function list_remote_backups() { return []; }
    public function get_remote_manifest(string $id): ?array { return null; }
    public function pull_backup($id) { throw new \RuntimeException('Archive not available locally. Import its parts before restoring.'); }
}
