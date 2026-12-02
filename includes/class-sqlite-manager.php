<?php
namespace RMS_Backup;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
require_once __DIR__ . '/class-local-paths.php';

/**
 * Manages safe, consistent online snapshots and coordinated restoration of SQLite databases
 * across the WordPress ecosystem (including rms-translate, ai-content-seo-pro, and custom stores),
 * supporting both inside-ABSPATH and outside-ABSPATH storage roots.
 */
class SQLite_Manager {

	/**
	 * Contract version for sqlite-manifest.json and filter payloads.
	 */
	const CONTRACT_VERSION = '1.1.0';

	/**
	 * Plugins that require explicit owner registration and owner-approved restore callbacks.
	 */
	const MANAGED_OWNER_PLUGINS = array(
		'ai-content-seo-pro',
		'rms-translate',
		'rms-smtp',
	);

	/**
	 * Discover all registered and auto-detected SQLite stores on this site for backup.
	 *
	 * Discovery is strictly read-only and never creates directories or databases.
	 * Canaries, symlinks, empty files, and temporary/journal files are excluded.
	 *
	 * @return array<string, array<string, mixed>> Indexed by store_id.
	 */
	public function discover_stores() {
		$stores = array();

		// 1. Auto-discover rms-translate (if not yet registered via filter)
		$rmst_stores = $this->discover_rms_translate( false );
		foreach ( $rmst_stores as $store ) {
			$stores[ $store['store_id'] ] = $store;
		}

		// 2. Auto-discover ai-content-seo-pro sidecar stores (if not yet registered via filter)
		$aiseo_stores = $this->discover_aiseo_sidecar();
		foreach ( $aiseo_stores as $store ) {
			$stores[ $store['store_id'] ] = $store;
		}

		// 3. Auto-discover custom external SQLite paths from settings
		$custom_stores = $this->discover_custom_paths();
		foreach ( $custom_stores as $store ) {
			$stores[ $store['store_id'] ] = $store;
		}

		// 4. Allow plugins (rms-translate, ai-content-seo-pro, etc.) to register or override stores via contract filter
		$filtered = apply_filters( 'rms_backup_sqlite_stores', array_values( $stores ) );

		return $this->normalize_discovered_stores( $filtered, true );
	}

	/**
	 * Discover trusted owner registrations for restore.
	 *
	 * Unlike backup discovery, restore discovery only trusts explicit owner registrations
	 * (via `rms_backup_sqlite_stores` or `rms_backup_sqlite_restore_stores`)
	 * and never guesses paths for managed plugins without their callbacks.
	 *
	 * @param array<string, mixed> $manifest Decoded sqlite-manifest.json.
	 * @return array<string, array<string, mixed>> Indexed by store_id.
	 */
	public function discover_stores_for_restore( array $manifest = array() ) {
		$seed = array();

		// If RMST_DB is active, ensure its restore callbacks are available even on a fresh site where the file doesn't exist yet
		$rmst_restore = $this->discover_rms_translate( true );
		foreach ( $rmst_restore as $store ) {
			$seed[] = $store;
		}

		// Custom user-configured paths from local site settings (not from archive)
		$custom_stores = $this->discover_custom_paths();
		foreach ( $custom_stores as $store ) {
			$seed[] = $store;
		}

		$filtered = apply_filters( 'rms_backup_sqlite_stores', $seed );
		$filtered = apply_filters( 'rms_backup_sqlite_restore_stores', $filtered, $manifest );

		return $this->normalize_discovered_stores( $filtered, false );
	}

	/**
	 * Normalize and deduplicate a list of store descriptors.
	 *
	 * @param mixed $filtered         Raw array from filter.
	 * @param bool  $require_existing Whether the physical file must already exist and be non-empty.
	 * @return array<string, array<string, mixed>>
	 */
	private function normalize_discovered_stores( $filtered, $require_existing = true ) {
		$final         = array();
		$seen_realpath = array();

		if ( ! is_array( $filtered ) ) {
			return $final;
		}

		foreach ( $filtered as $item ) {
			if ( ! is_array( $item ) || empty( $item['path'] ) ) {
				continue;
			}

			$raw_path = (string) $item['path'];
			if ( is_link( $raw_path ) ) {
				continue;
			}

			$base = basename( $raw_path );
			if ( $this->is_excluded_filename( $base ) ) {
				continue;
			}

			if ( $require_existing ) {
				if ( ! is_file( $raw_path ) || (int) @filesize( $raw_path ) <= 0 ) {
					continue;
				}
			}

			$path     = wp_normalize_path( $raw_path );
			$real     = realpath( $raw_path );
			$real_key = false !== $real ? wp_normalize_path( $real ) : $path;

			$store_id = ! empty( $item['store_id'] )
				? sanitize_key( (string) $item['store_id'] )
				: 'sqlite-' . substr( md5( $real_key ), 0, 12 );

			if ( isset( $seen_realpath[ $real_key ] ) ) {
				$existing_id = $seen_realpath[ $real_key ];
				unset( $final[ $existing_id ] );
			}

			$seen_realpath[ $real_key ] = $store_id;
			$final[ $store_id ]         = array(
				'store_id'                => $store_id,
				'plugin_slug'             => sanitize_key( (string) ( $item['plugin_slug'] ?? 'custom' ) ),
				'role'                    => sanitize_key( (string) ( $item['role'] ?? 'primary' ) ),
				'label'                   => sanitize_text_field( (string) ( $item['label'] ?? basename( $path ) ) ),
				'path'                    => $path,
				'blog_id'                 => isset( $item['blog_id'] ) ? (int) $item['blog_id'] : get_current_blog_id(),
				'owner_signature'         => isset( $item['owner_signature'] ) ? (string) $item['owner_signature'] : '',
				'schema_version'          => isset( $item['schema_version'] ) ? (string) $item['schema_version'] : '',
				'option_keys'             => isset( $item['option_keys'] ) && is_array( $item['option_keys'] ) ? array_map( 'sanitize_key', $item['option_keys'] ) : array(),
				'snapshot_callback'       => isset( $item['snapshot_callback'] ) && is_callable( $item['snapshot_callback'] ) ? $item['snapshot_callback'] : null,
				'before_restore_callback' => isset( $item['before_restore_callback'] ) && is_callable( $item['before_restore_callback'] ) ? $item['before_restore_callback'] : null,
				'restore_callback'        => isset( $item['restore_callback'] ) && is_callable( $item['restore_callback'] ) ? $item['restore_callback'] : null,
				'after_restore_callback'  => isset( $item['after_restore_callback'] ) && is_callable( $item['after_restore_callback'] ) ? $item['after_restore_callback'] : null,
				'abort_restore_callback'  => isset( $item['abort_restore_callback'] ) && is_callable( $item['abort_restore_callback'] )
					? $item['abort_restore_callback']
					: ( 'rms-translate' === sanitize_key( (string) ( $item['plugin_slug'] ?? '' ) ) && class_exists( '\RMST_DB' ) && method_exists( '\RMST_DB', 'resume' ) ? array( '\RMST_DB', 'resume' ) : null ),
			);
		}

		return $final;
	}

	/**
	 * Check whether a filename is a canary, temporary file, or journal file that must never be registered.
	 *
	 * @param string $basename File basename.
	 * @return bool
	 */
	private function is_excluded_filename( $basename ) {
		if ( '' === $basename || '.' === $basename || '..' === $basename ) {
			return true;
		}
		if (
			0 === strpos( $basename, 'exposure-canary-' ) ||
			false !== strpos( $basename, '.tmp' ) ||
			false !== strpos( $basename, '.restore-' ) ||
			1 === preg_match( '/-(wal|shm|journal)$/i', $basename )
		) {
			return true;
		}
		return false;
	}

	/**
	 * Auto-discover rms-translate SQLite database when RMST_DB is present.
	 *
	 * @param bool $for_restore Whether discovery is running for restore (allows non-existent target file if RMST_DB is loaded).
	 * @return array<int, array<string, mixed>>
	 */
	private function discover_rms_translate( $for_restore = false ) {
		$found = array();
		if ( ! class_exists( '\RMST_DB' ) ) {
			return $found;
		}

		$path = '';
		if ( method_exists( '\RMST_DB', 'path' ) ) {
			try {
				$p = \RMST_DB::path();
				if ( is_string( $p ) && '' !== $p ) {
					$path = $p;
				}
			} catch ( \Throwable $e ) {
				$path = '';
			}
		}

		if ( '' === $path || ( ! $for_restore && ( ! is_file( $path ) || is_link( $path ) || (int) @filesize( $path ) <= 0 ) ) ) {
			return $found;
		}

		$norm = wp_normalize_path( $path );

		$descriptor = array(
			'store_id'        => 'rms-translate-main',
			'plugin_slug'     => 'rms-translate',
			'role'            => 'translations',
			'label'           => 'RMS Translate Dictionary',
			'path'            => $norm,
			'blog_id'         => get_current_blog_id(),
			'owner_signature' => defined( '\RMST_DB::OWNER_SIGNATURE' ) ? \RMST_DB::OWNER_SIGNATURE : 'rms-translate-v1',
			'schema_version'  => defined( '\RMST_DB::SCHEMA_VERSION' ) ? (string) \RMST_DB::SCHEMA_VERSION : '',
			'option_keys'     => array( 'rmst_storage' ),
		);

		if ( method_exists( '\RMST_DB', 'create_snapshot' ) ) {
			$descriptor['snapshot_callback'] = array( '\RMST_DB', 'create_snapshot' );
		}
		if ( method_exists( '\RMST_DB', 'before_restore' ) ) {
			$descriptor['before_restore_callback'] = array( '\RMST_DB', 'before_restore' );
		}
		if ( method_exists( '\RMST_DB', 'after_restore' ) ) {
			$descriptor['after_restore_callback'] = array( '\RMST_DB', 'after_restore' );
		}

		$found[] = $descriptor;
		return $found;
	}

	/** Compatible plugins register their stores through the rms_backup_sqlite_stores filter. */
    private function discover_aiseo_sidecar() {
        return array();
    }

	/**
	 * Discover custom SQLite files or directories configured in WP Backup Pro settings.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function discover_custom_paths() {
		$found    = array();
		$settings = get_option( 'rms_backup_settings', array() );
		$raw      = isset( $settings['external_sqlite_paths'] ) ? (string) $settings['external_sqlite_paths'] : '';
		if ( '' === trim( $raw ) ) {
			return $found;
		}

		$lines = array_filter( array_map( 'trim', explode( "\n", $raw ) ) );
		foreach ( $lines as $line ) {
			$candidates = array();
			if ( is_file( $line ) && ! is_link( $line ) ) {
				$candidates[] = $line;
			} elseif ( is_dir( $line ) && ! is_link( $line ) ) {
				$g1         = glob( rtrim( $line, '/\\' ) . '/*.sqlite' );
				$g2         = glob( rtrim( $line, '/\\' ) . '/*.sqlite3' );
				$g3         = glob( rtrim( $line, '/\\' ) . '/*.db' );
				$candidates = array_merge(
					is_array( $g1 ) ? $g1 : array(),
					is_array( $g2 ) ? $g2 : array(),
					is_array( $g3 ) ? $g3 : array()
				);
			}

			foreach ( $candidates as $file ) {
				if ( ! is_file( $file ) || is_link( $file ) || (int) @filesize( $file ) <= 0 ) {
					continue;
				}
				if ( $this->is_excluded_filename( basename( $file ) ) ) {
					continue;
				}
				$real     = realpath( $file );
				$norm     = false !== $real ? wp_normalize_path( $real ) : wp_normalize_path( $file );
				$store_id = 'custom-' . substr( md5( $norm ), 0, 10 );
				$found[]  = array(
					'store_id'                => $store_id,
					'plugin_slug'             => 'custom',
					'role'                    => 'custom',
					'label'                   => 'Custom SQLite (' . basename( $norm ) . ')',
					'path'                    => $norm,
					'blog_id'                 => get_current_blog_id(),
					'before_restore_callback' => '__return_true',
				);
			}
		}

		return $found;
	}

	/**
	 * Return all live SQLite file paths (including -wal, -shm, and -journal companion files)
	 * so File_Scanner can exclude them from raw file copying.
	 *
	 * @return array<int, string>
	 */
	public function get_excluded_live_paths() {
		$stores   = $this->discover_stores();
		$excluded = array();
		foreach ( $stores as $store ) {
			$path       = $store['path'];
			$excluded[] = $path;
			$excluded[] = $path . '-wal';
			$excluded[] = $path . '-shm';
			$excluded[] = $path . '-journal';
		}
		return array_values( array_unique( $excluded ) );
	}

	/**
	 * Create consistent hot snapshots of all discovered SQLite databases into $temp_dir/sqlite/.
	 *
	 * Snapshots are consistent per individual file (not atomic across multiple SQLite files and MySQL).
	 * If an owner snapshot callback fails, no raw fallback copy is ever attempted.
	 *
	 * @param string      $temp_dir Temporary directory for the active backup job.
	 * @param Logger|null $logger   Optional logger instance.
	 * @return array{manifest: array<string, mixed>, files: array<int, string>, excluded_live_paths: array<int, string>}
	 */
	public function create_snapshots( $temp_dir, $logger = null ) {
		$stores   = $this->discover_stores();
		$snap_dir = rtrim( $temp_dir, '/\\' ) . '/sqlite';

		$manifest = array(
			'contract_version' => self::CONTRACT_VERSION,
			'consistency_mode' => 'per_file_online_snapshot',
			'created_at_utc'   => gmdate( 'Y-m-d\TH:i:s\Z' ),
			'site_url'         => site_url(),
			'blog_id'          => get_current_blog_id(),
			'stores'           => array(),
			'skipped_stores'   => array(),
		);

		$snapshot_files = array();
		$excluded_live  = $this->get_excluded_live_paths();

		if ( empty( $stores ) ) {
			return array(
				'manifest'            => $manifest,
				'files'               => array(),
				'excluded_live_paths' => array(),
			);
		}

		$this->ensure_directory_guards( $snap_dir );

		foreach ( $stores as $store_id => $store ) {
			$source_path = $store['path'];
			if ( ! is_file( $source_path ) || is_link( $source_path ) || ! is_readable( $source_path ) || (int) @filesize( $source_path ) <= 0 ) {
				$manifest['skipped_stores'][ $store_id ] = 'source_unavailable';
				continue;
			}

			$ext           = pathinfo( $source_path, PATHINFO_EXTENSION );
			$snap_filename = $store_id . '.' . ( $ext ? $ext : 'sqlite3' );
			$dest_path     = $snap_dir . '/' . $snap_filename;
			// Another registered owner may store its live database or WAL files
			// at this destination. Check all stores, including hard-link aliases,
			// before retiring a prior job output.
			$destination_real = realpath( $dest_path );
			$destination_stat = false !== $destination_real ? @stat( $dest_path ) : false;
			$collision = false;
			if ( false !== $destination_real ) {
				foreach ( $stores as $live_store ) {
					$live_path = $live_store['path'];
					foreach ( array( $live_path, $live_path . '-wal', $live_path . '-shm', $live_path . '-journal' ) as $protected_path ) {
						$protected_real = realpath( $protected_path );
						$protected_stat = false !== $protected_real ? @stat( $protected_path ) : false;
						if ( false !== $protected_real && ( $destination_real === $protected_real
							|| ( $destination_stat && $protected_stat && $destination_stat['dev'] === $protected_stat['dev'] && $destination_stat['ino'] === $protected_stat['ino'] ) ) ) {
							$collision = true;
							break 2;
						}
					}
				}
			}
			if ( $collision ) {
				$manifest['skipped_stores'][ $store_id ] = 'source_destination_collision';
				continue;
			}

			// An existing entry has no proven ownership. Preserve it and report
			// this store as incomplete instead of removing another file.
			if ( file_exists( $dest_path ) || is_link( $dest_path ) ) {
				$manifest['skipped_stores'][ $store_id ] = 'destination_occupied';
				continue;
			}

			$method_used = '';
			try {
				$method_used = $this->perform_hot_snapshot( $store, $source_path, $dest_path );
			} catch ( \Throwable $e ) {
				$manifest['skipped_stores'][ $store_id ] = 'snapshot_failed';
				if ( $logger ) {
					$logger->log( sprintf( 'SQLite snapshot failed for %s: %s', $store_id, $e->getMessage() ), 'WARNING' );
				}
				// The callback may have created or replaced this path; ownership
				// is unknown, so leave it out of the archive without deleting it.
				continue;
			}

			// Verify standalone integrity and inspect role-accurate metadata
			$meta = $this->verify_and_inspect_snapshot( $dest_path, (string) $store['plugin_slug'], (string) $store['role'] );
			if ( ! $meta['valid'] ) {
				$manifest['skipped_stores'][ $store_id ] = 'integrity_failed';
				// A callback-owned result cannot safely be deleted here.
				if ( $logger ) {
					$logger->log( sprintf( 'SQLite snapshot integrity check failed for %s: %s', $store_id, $meta['error'] ), 'WARNING' );
				}
				continue;
			}

			$store_entry = array(
				'store_id'        => $store_id,
				'plugin_slug'     => $store['plugin_slug'],
				'role'            => $store['role'],
				'label'           => $store['label'],
				'blog_id'         => $store['blog_id'],
				'archive_file'    => 'sqlite/' . $snap_filename,
				'original_name'   => basename( $source_path ),
				'snapshot_method' => $method_used,
				'size_bytes'      => (int) filesize( $dest_path ),
				'sha256'          => hash_file( 'sha256', $dest_path ),
				'user_version'    => $meta['user_version'],
				'application_id'  => $meta['application_id'],
				'schema_version'  => '' !== $store['schema_version'] ? $store['schema_version'] : $meta['schema_version'],
				'owner_signature' => '' !== $store['owner_signature'] ? $store['owner_signature'] : $meta['owner_signature'],
				'table_count'     => $meta['table_count'],
			);

			$manifest['stores'][ $store_id ] = $store_entry;
			$snapshot_files[]                = $dest_path;

			if ( $logger ) {
				$logger->log(
					sprintf(
						'SQLite snapshot created: %s (%s, method: %s, sha256: %s...)',
						$store_id,
						size_format( $store_entry['size_bytes'] ),
						$method_used,
						substr( $store_entry['sha256'], 0, 12 )
					),
					'INFO'
				);
			}
		}

		if ( ! empty( $snapshot_files ) || ! empty( $manifest['skipped_stores'] ) ) {
			$manifest_file = $snap_dir . '/sqlite-manifest.json';
			Local_Paths::write_metadata_json( $snap_dir, 'sqlite-manifest.json', $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
			$snapshot_files[] = $manifest_file;
		}

		return array(
			'manifest'            => $manifest,
			'files'               => $snapshot_files,
			'excluded_live_paths' => $excluded_live,
		);
	}

	/**
	 * Execute a consistent online snapshot of a single SQLite file.
	 *
	 * Rules:
	 * 1. If the owner registered `snapshot_callback`, it is authoritative. Any failure (`WP_Error` or non-true)
	 *    aborts the snapshot for that store immediately — never falls back to raw copying.
	 * 2. Otherwise, uses `SQLite3::backup()` (Online Backup API) or `PDO VACUUM INTO`.
	 * 3. `PRAGMA wal_checkpoint(PASSIVE)` + raw file copy is strictly forbidden because it can copy incomplete WAL state.
	 *
	 * @param array<string, mixed> $store       Store descriptor.
	 * @param string               $source_path Source SQLite file path.
	 * @param string               $dest_path   Destination snapshot file path (must not exist yet).
	 * @return string Name of the snapshot method used.
	 * @throws \Exception When snapshot fails.
	 */
	private function perform_hot_snapshot( array $store, $source_path, $dest_path ) {
		if ( realpath( $source_path ) === realpath( $dest_path ) ) {
			throw new \Exception( 'Snapshot destination must not equal source path.' );
		}

		// 1. Authoritative callback registered by owner plugin
		if ( ! empty( $store['snapshot_callback'] ) && is_callable( $store['snapshot_callback'] ) ) {
			$res = call_user_func( $store['snapshot_callback'], $dest_path, $store );
			if ( is_wp_error( $res ) ) {
				throw new \Exception( $res->get_error_message() ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
			}
			if ( true !== $res || ! is_file( $dest_path ) || is_link( $dest_path ) || (int) @filesize( $dest_path ) <= 0 ) {
				throw new \Exception( 'Owner snapshot_callback did not return explicit true or produced an empty file.' );
			}
			if ( ! @Local_Paths::set_permissions( $dest_path, 0600 ) ) {
				throw new \Exception( 'Cannot protect owner SQLite snapshot.' );
			}
			return 'plugin_callback';
		}

		$errors = array();

		// 2. Native SQLite3 Online Backup API (SQLite3::backup) with exclusive destination creation
		if ( class_exists( '\SQLite3' ) && method_exists( '\SQLite3', 'backup' ) ) {
			$fh = @fopen( $dest_path, 'x' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			if ( false === $fh ) {
				throw new \Exception( 'Snapshot destination already exists or cannot be exclusively created.' );
			}
			$closed = fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			if ( ! $closed || ! @Local_Paths::set_permissions( $dest_path, 0600 ) ) {
				@Local_Paths::delete_file( $dest_path );
				throw new \Exception( 'Cannot create private SQLite snapshot destination.' );
			}

			$src = null;
			$dst = null;
			try {
				$src = new \SQLite3( $source_path, SQLITE3_OPEN_READONLY );
				$src->enableExceptions( true );
				$src->busyTimeout( 5000 );

				$dst = new \SQLite3( $dest_path, SQLITE3_OPEN_READWRITE );
				$dst->enableExceptions( true );
				$dst->busyTimeout( 5000 );

				$ok    = $src->backup( $dst );
				$jmode = strtolower( (string) $dst->querySingle( 'PRAGMA journal_mode=DELETE' ) );
				$qchk  = strtolower( (string) $dst->querySingle( 'PRAGMA quick_check(1)' ) );
				$close_error = self::close_snapshot_connections( array( $dst, $src ) );
				$dst = null;
				$src = null;
				if ( null !== $close_error ) {
					throw $close_error;
				}

				if ( $ok && 'delete' === $jmode && 'ok' === $qchk && is_file( $dest_path ) && filesize( $dest_path ) > 0 ) {
					if ( ! @Local_Paths::set_permissions( $dest_path, 0600 ) ) {
						throw new \Exception( 'Cannot protect SQLite online snapshot.' );
					}
					return 'sqlite3_online_backup';
				}
				@Local_Paths::delete_file( $dest_path );
				$errors[] = 'SQLite3::backup verification failed';
			} catch ( \Throwable $e ) {
				$cleanup_error = self::close_snapshot_connections( array( $dst, $src ) );
				@Local_Paths::delete_file( $dest_path );
				if ( null !== $cleanup_error || isset( $close_error ) && null !== $close_error ) {
					throw new \RuntimeException( 'SQLite snapshot connection cleanup failed.', 0, $e ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
				}
				$errors[] = 'SQLite3::backup: ' . $e->getMessage();
			}
		}

		// 3. PDO VACUUM INTO (SQLite 3.27+, creates standalone DELETE-mode copy atomically)
		if ( class_exists( '\PDO' ) && in_array( 'sqlite', \PDO::getAvailableDrivers(), true ) ) { // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
			if ( file_exists( $dest_path ) ) {
				@Local_Paths::delete_file( $dest_path );
			}
			try {
				$pdo = new \PDO( // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
					'sqlite:' . $source_path,
					null,
					null,
					array(
						\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION, // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
					)
				);
				$pdo->exec( 'PRAGMA busy_timeout = 5000' );
				$escaped_dest = str_replace( "'", "''", $dest_path );
				$pdo->exec( "VACUUM INTO '{$escaped_dest}'" );
				$pdo = null;

				if ( is_file( $dest_path ) && filesize( $dest_path ) > 0 ) {
					if ( ! @Local_Paths::set_permissions( $dest_path, 0600 ) ) {
						throw new \Exception( 'Cannot protect PDO SQLite snapshot.' );
					}
					return 'pdo_vacuum_into';
				}
			} catch ( \Throwable $e ) {
				@Local_Paths::delete_file( $dest_path );
				$errors[] = 'PDO VACUUM INTO: ' . $e->getMessage();
			}
		}

		throw new \Exception( 'No safe online SQLite backup method succeeded (' . implode( ' | ', $errors ) . ')' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
	}

	/** Attempt every independent close; never let one failure hide another resource. */
	private static function close_snapshot_connections( array $connections ): ?\Throwable {
		$failure = null;
		foreach ( $connections as $connection ) {
			if ( null === $connection ) { continue; }
			try {
				if ( ! $connection->close() ) { throw new \RuntimeException( 'Cannot close SQLite snapshot connection.' ); }
			} catch ( \Throwable $error ) { $failure = $failure ?? $error; }
		}
		return $failure;
	}

	/**
	 * Verify snapshot integrity (`PRAGMA quick_check(1)`), ensure standalone DELETE journal mode,
	 * and inspect role-specific metadata without fabricating owner signatures.
	 *
	 * @param string $snapshot_path Path to snapshot file.
	 * @param string $plugin_slug   Owner plugin slug.
	 * @param string $role          Logical store role.
	 * @return array<string, mixed>
	 */
	public function verify_and_inspect_snapshot( $snapshot_path, $plugin_slug = '', $role = '' ) {
		$result = array(
			'valid'           => false,
			'error'           => '',
			'user_version'    => 0,
			'application_id'  => 0,
			'schema_version'  => '',
			'owner_signature' => '',
			'table_count'     => 0,
		);

		if ( ! is_file( $snapshot_path ) || is_link( $snapshot_path ) || filesize( $snapshot_path ) < 100 ) {
			$result['error'] = 'Snapshot file is missing, a symlink, or smaller than SQLite header.';
			return $result;
		}

		// Verify SQLite3 magic header bytes ("SQLite format 3\0")
		$fh = null; $header = ''; $header_error = null;
		try {
			$fh = @fopen( $snapshot_path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			if ( ! $fh ) { throw new \RuntimeException( 'Cannot open SQLite snapshot header.' ); }
			$header = @fread( $fh, 16 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
		} catch ( \Throwable $error ) { $header_error = $error; }
		finally {
			try {
				if ( is_resource( $fh ) && ! @fclose( $fh ) ) { throw new \RuntimeException( 'Cannot close SQLite snapshot header.' ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			} catch ( \Throwable $error ) { $header_error = $header_error ?? $error; }
		}
		if ( null !== $header_error ) { $result['error'] = $header_error->getMessage(); return $result; }
		if ( "SQLite format 3\x00" !== $header ) {
			$result['error'] = 'Invalid SQLite3 magic header.';
			return $result;
		}

		if ( class_exists( '\SQLite3' ) ) {
			$db = null;
			try {
				$db = new \SQLite3( $snapshot_path, SQLITE3_OPEN_READWRITE );
				$db->enableExceptions( true );
				$db->busyTimeout( 5000 );
				$jmode = strtolower( (string) $db->querySingle( 'PRAGMA journal_mode=DELETE' ) );
				if ( 'delete' !== $jmode ) {
					throw new \RuntimeException( 'Could not normalize snapshot journal_mode to DELETE.' );
				}

				$check = (string) $db->querySingle( 'PRAGMA quick_check(1)' );
				if ( 'ok' !== strtolower( trim( $check ) ) ) {
					throw new \RuntimeException( 'PRAGMA quick_check failed: ' . $check );
				}

				$result['user_version']   = (int) $db->querySingle( 'PRAGMA user_version' );
				$result['application_id'] = (int) $db->querySingle( 'PRAGMA application_id' );
				$result['table_count']    = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'" );

				$this->extract_owner_metadata_sqlite3( $db, $plugin_slug, $role, $result );

				$close_error = self::close_snapshot_connections( array( $db ) );
				$db = null;
				if ( null !== $close_error ) { throw $close_error; }
				$result['valid'] = true;
				return $result;
			} catch ( \Throwable $e ) {
				self::close_snapshot_connections( array( $db ) );
				$result['error'] = $e->getMessage();
				return $result;
			}
		}

		if ( class_exists( '\PDO' ) && in_array( 'sqlite', \PDO::getAvailableDrivers(), true ) ) { // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
			try {
				$pdo = new \PDO( // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
					'sqlite:' . $snapshot_path,
					null,
					null,
					array( \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION ) // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- PDO is used only to open SQLite database files registered by plugins; $wpdb connects to MySQL and cannot open SQLite.
				);
				$pdo->exec( 'PRAGMA busy_timeout = 5000' );
				$jmode = strtolower( (string) $pdo->query( 'PRAGMA journal_mode = DELETE' )->fetchColumn() );
				if ( 'delete' !== $jmode ) {
					$result['error'] = 'Could not normalize snapshot journal_mode to DELETE.';
					return $result;
				}

				$check = (string) $pdo->query( 'PRAGMA quick_check(1)' )->fetchColumn();
				if ( 'ok' !== strtolower( trim( $check ) ) ) {
					$result['error'] = 'PRAGMA quick_check failed: ' . $check;
					return $result;
				}

				$result['user_version']   = (int) $pdo->query( 'PRAGMA user_version' )->fetchColumn();
				$result['application_id'] = (int) $pdo->query( 'PRAGMA application_id' )->fetchColumn();
				$result['table_count']    = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'" )->fetchColumn();

				$this->extract_owner_metadata_pdo( $pdo, $plugin_slug, $role, $result );

				$pdo             = null;
				$result['valid'] = true;
				return $result;
			} catch ( \Throwable $e ) {
				$result['error'] = $e->getMessage();
				return $result;
			}
		}

		$result['error'] = 'Neither SQLite3 nor PDO_SQLITE extension is available.';
		return $result;
	}

	/**
	 * Extract role-specific schema/owner metadata via SQLite3 and validate role schema when known.
	 *
	 * @param \SQLite3             $db          Open database handle.
	 * @param string               $plugin_slug Plugin identifier.
	 * @param string               $role        Store role.
	 * @param array<string, mixed> &$result     Result array to populate.
	 * @throws \RuntimeException If role validation fails.
	 */
	private function extract_owner_metadata_sqlite3( \SQLite3 $db, $plugin_slug, $role, array &$result ) {
		if ( 'ai-content-seo-pro' === $plugin_slug ) {
			if ( 'operational' === $role || 0 === strpos( $role, 'archive-' ) ) {
				$has_meta = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sidecar_meta'" );
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing sidecar_meta table for AISEO ' . $role . ' store.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
				}
				$sig = (string) $db->querySingle( "SELECT value FROM sidecar_meta WHERE key='owner_signature'" );
				if ( 'aiseo-sidecar-v1' !== $sig ) {
					throw new \RuntimeException( 'Invalid owner_signature for AISEO ' . $role . ' store.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
				}
				$result['owner_signature'] = $sig;
				$result['schema_version']  = (string) $db->querySingle( "SELECT value FROM sidecar_meta WHERE key='schema_version'" );
			} elseif ( 'analytics' === $role ) {
				$has_meta = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='analytics_meta'" );
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing analytics_meta table for AISEO analytics store.' );
				}
				$sig = (string) $db->querySingle( "SELECT value FROM analytics_meta WHERE key='owner'" );
				if ( 'aiseo-analytics-v1' !== $sig ) {
					throw new \RuntimeException( 'Invalid owner signature for AISEO analytics store.' );
				}
				$result['owner_signature'] = $sig;
				$result['schema_version']  = (string) $db->querySingle( "SELECT value FROM analytics_meta WHERE key='schema_version'" );
			} elseif ( 'semantic' === $role ) {
				$has_meta = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='semantic_meta'" );
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing semantic_meta table for AISEO semantic store.' );
				}
				$ver        = (int) $db->querySingle( "SELECT value FROM semantic_meta WHERE key='schema_version'" );
				$core_count = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('documents','embeddings')" );
				if ( $ver < 1 || $ver > 3 || 2 !== $core_count ) {
					throw new \RuntimeException( 'Invalid schema for AISEO semantic store.' );
				}
				// Semantic store has schema_version metadata, not an owner_signature row
				$result['schema_version']  = (string) $ver;
				$result['owner_signature'] = '';
			} else {
				throw new \RuntimeException( 'Unknown AISEO SQLite store role: ' . $role ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
			}
			return;
		}

		if ( 'rms-translate' === $plugin_slug ) {
			$core_count = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('content_translations','jobs')" );
			if ( 2 !== $core_count ) {
				throw new \RuntimeException( 'Missing required tables (content_translations, jobs) for RMS Translate store.' );
			}
			$result['schema_version'] = (string) $result['user_version'];
			return;
		}

		$has_meta = (int) $db->querySingle( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sidecar_meta'" );
		if ( $has_meta > 0 ) {
			$result['schema_version']  = (string) $db->querySingle( "SELECT value FROM sidecar_meta WHERE key='schema_version'" );
			$result['owner_signature'] = (string) $db->querySingle( "SELECT value FROM sidecar_meta WHERE key='owner_signature'" );
		}
	}

	/**
	 * Extract role-specific schema/owner metadata via PDO and validate role schema when known.
	 *
	 * @param \PDO                 $pdo         Open PDO handle.
	 * @param string               $plugin_slug Plugin identifier.
	 * @param string               $role        Store role.
	 * @param array<string, mixed> &$result     Result array to populate.
	 * @throws \RuntimeException If role validation fails.
	 */
	private function extract_owner_metadata_pdo( \PDO $pdo, $plugin_slug, $role, array &$result ) {
		if ( 'ai-content-seo-pro' === $plugin_slug ) {
			if ( 'operational' === $role || 0 === strpos( $role, 'archive-' ) ) {
				$has_meta = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sidecar_meta'" )->fetchColumn();
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing sidecar_meta table for AISEO ' . $role . ' store.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
				}
				$sig = (string) $pdo->query( "SELECT value FROM sidecar_meta WHERE key='owner_signature'" )->fetchColumn();
				if ( 'aiseo-sidecar-v1' !== $sig ) {
					throw new \RuntimeException( 'Invalid owner_signature for AISEO ' . $role . ' store.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
				}
				$result['owner_signature'] = $sig;
				$result['schema_version']  = (string) $pdo->query( "SELECT value FROM sidecar_meta WHERE key='schema_version'" )->fetchColumn();
			} elseif ( 'analytics' === $role ) {
				$has_meta = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='analytics_meta'" )->fetchColumn();
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing analytics_meta table for AISEO analytics store.' );
				}
				$sig = (string) $pdo->query( "SELECT value FROM analytics_meta WHERE key='owner'" )->fetchColumn();
				if ( 'aiseo-analytics-v1' !== $sig ) {
					throw new \RuntimeException( 'Invalid owner signature for AISEO analytics store.' );
				}
				$result['owner_signature'] = $sig;
				$result['schema_version']  = (string) $pdo->query( "SELECT value FROM analytics_meta WHERE key='schema_version'" )->fetchColumn();
			} elseif ( 'semantic' === $role ) {
				$has_meta = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='semantic_meta'" )->fetchColumn();
				if ( $has_meta <= 0 ) {
					throw new \RuntimeException( 'Missing semantic_meta table for AISEO semantic store.' );
				}
				$ver        = (int) $pdo->query( "SELECT value FROM semantic_meta WHERE key='schema_version'" )->fetchColumn();
				$core_count = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('documents','embeddings')" )->fetchColumn();
				if ( $ver < 1 || $ver > 3 || 2 !== $core_count ) {
					throw new \RuntimeException( 'Invalid schema for AISEO semantic store.' );
				}
				$result['schema_version']  = (string) $ver;
				$result['owner_signature'] = '';
			} else {
				throw new \RuntimeException( 'Unknown AISEO SQLite store role: ' . $role ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
			}
			return;
		}

		if ( 'rms-translate' === $plugin_slug ) {
			$core_count = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('content_translations','jobs')" )->fetchColumn();
			if ( 2 !== $core_count ) {
				throw new \RuntimeException( 'Missing required tables (content_translations, jobs) for RMS Translate store.' );
			}
			$result['schema_version'] = (string) $result['user_version'];
			return;
		}

		$has_meta = (int) $pdo->query( "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sidecar_meta'" )->fetchColumn();
		if ( $has_meta > 0 ) {
			$result['schema_version']  = (string) $pdo->query( "SELECT value FROM sidecar_meta WHERE key='schema_version'" )->fetchColumn();
			$result['owner_signature'] = (string) $pdo->query( "SELECT value FROM sidecar_meta WHERE key='owner_signature'" )->fetchColumn();
		}
	}

	/**
	 * Coordinated two-phase restoration of SQLite snapshots from `$extract_dir/sqlite/sqlite-manifest.json`.
	 *
	 * Security & Consistency Guarantees:
	 * 1. Never resolves target paths from archive metadata (`original_path` / `location`); target paths come
	 *    exclusively from the current site's trusted owner registration (`discover_stores_for_restore`).
	 * 2. Missing owner registration for any store rejects the restore immediately (including fresh-site restores
	 *    where an owner did not register a restore descriptor).
	 * 3. Validates archive paths against extraction-root traversal and symlinks, verifies SHA-256, `quick_check(1)`,
	 *    blog_id, and role-specific schema before touching any live file.
	 * 4. Requires explicit `true` from every store's `before_restore_callback` (and batch begin filter) BEFORE
	 *    any file replacement starts. `false`, `null`, or `WP_Error` aborts the entire batch.
	 * 5. Never modifies `aiseo_sqlite_owner_policy` or `aiseo_sqlite_epoch` directly, and never deletes `-wal` or `-shm`
	 *    after `rename()`.
	 * 6. Preserves all staged files and `sqlite-manifest.json` on failure for diagnostics/recovery.
	 *
	 * @param string      $extract_dir Extracted backup temporary directory.
	 * @param Logger|null $logger      Optional logger instance.
	 * @return array<string, mixed> Summary of restored stores.
	 * @throws \Exception If validation, owner registration, or restoration fails.
	 */
	public function restore_snapshots( $extract_dir, $logger = null ) {
		$sqlite_extract_root = rtrim( $extract_dir, '/\\' ) . '/sqlite';
		$manifest_path       = $sqlite_extract_root . '/sqlite-manifest.json';
		$summary             = array(
			'restored_count' => 0,
			'stores'         => array(),
		);

		if ( ! file_exists( $manifest_path ) ) {
			return $summary;
		}

		if ( is_link( $sqlite_extract_root ) || is_link( $manifest_path ) || ! is_file( $manifest_path ) ) {
			throw new \Exception( 'Invalid or symlinked sqlite-manifest.json in extraction directory.' );
		}

		$real_sqlite_root = realpath( $sqlite_extract_root );
		if ( false === $real_sqlite_root ) {
			throw new \Exception( 'Could not resolve extraction root for SQLite snapshots.' );
		}
		$real_sqlite_root = rtrim( wp_normalize_path( $real_sqlite_root ), '/' );

		$manifest = Local_Paths::read_json( $manifest_path );
		if ( ! is_array( $manifest ) || empty( $manifest['stores'] ) || ! is_array( $manifest['stores'] ) ) {
			throw new \Exception( 'Corrupted or empty sqlite-manifest.json.' );
		}

		// Acquire exclusive maintenance barrier lock for SQLite restore batch
		if ( ! file_exists( RMS_BACKUP_UPLOAD_DIR ) ) {
			wp_mkdir_p( RMS_BACKUP_UPLOAD_DIR );
		}
		$lock_file = RMS_BACKUP_UPLOAD_DIR . '/sqlite-restore.lock';
		$lock_fp = $this->acquire_restore_lock( $lock_file );
		$current_blog_id   = get_current_blog_id();
		$restore_plan      = array();
		$entered_stores    = array();
		$primary_error     = null;

		try {
			$registered_stores = $this->discover_stores_for_restore( $manifest );
			// =========================================================================
			// PHASE 1: Pre-flight Validation & Owner Quiescence Check (Zero mutations)
			// =========================================================================
			foreach ( $manifest['stores'] as $store_id => $store_entry ) {
				if ( ! is_array( $store_entry ) ) {
					throw new \Exception( sprintf( 'Invalid manifest entry for SQLite store %s.', (string) $store_id ) );
				}

				$store_id    = sanitize_key( (string) ( $store_entry['store_id'] ?? $store_id ) );
				$plugin_slug = sanitize_key( (string) ( $store_entry['plugin_slug'] ?? '' ) );
				$role        = sanitize_key( (string) ( $store_entry['role'] ?? '' ) );
				$entry_blog  = isset( $store_entry['blog_id'] ) ? (int) $store_entry['blog_id'] : 0;

				// 1a. Validate archive relative path against traversal and symlinks
				$rel_archive = ltrim( str_replace( '\\', '/', (string) ( $store_entry['archive_file'] ?? '' ) ), '/' );
				if (
					1 !== preg_match( '/^sqlite\/[a-zA-Z0-9_.-]+\.(sqlite|sqlite3|db)$/D', $rel_archive ) ||
					false !== strpos( $rel_archive, '..' ) ||
					false !== strpos( $rel_archive, '://' )
				) {
					throw new \Exception( sprintf( 'Unsafe archive_file path in sqlite-manifest.json for store %s.', $store_id ) );
				}

				$staged_file = rtrim( $extract_dir, '/\\' ) . '/' . $rel_archive;
				if ( ! is_file( $staged_file ) || is_link( $staged_file ) ) {
					throw new \Exception( sprintf( 'Staged SQLite file for store %s is missing or is a symlink.', $store_id ) );
				}

				$real_staged = realpath( $staged_file );
				if ( false === $real_staged || 0 !== strpos( wp_normalize_path( $real_staged ), $real_sqlite_root . '/' ) ) {
					throw new \Exception( sprintf( 'Staged SQLite file for store %s escaped the extraction root.', $store_id ) );
				}

				// 1b. Require trusted current owner registration (never trust archive paths)
				if ( empty( $registered_stores[ $store_id ] ) || ! is_array( $registered_stores[ $store_id ] ) ) {
					throw new \Exception(
						sprintf(
							'Refusing SQLite restore for %s (%s): owner plugin has not registered a trusted restore target for this store.',
							$store_id,
							'' !== $plugin_slug ? $plugin_slug : 'unknown'
						)
					);
				}

				$owner_reg = $registered_stores[ $store_id ];

				// Verify blog_id, plugin_slug, and role match the trusted owner registration
				if (
					(int) $owner_reg['blog_id'] !== $current_blog_id ||
					( $entry_blog > 0 && $entry_blog !== $current_blog_id ) ||
					$owner_reg['plugin_slug'] !== $plugin_slug ||
					$owner_reg['role'] !== $role
				) {
					throw new \Exception(
						sprintf(
							'SQLite store identity mismatch for %s (blog/plugin/role does not match current owner registration).',
							$store_id
						)
					);
				}

				$target_path = (string) ( $owner_reg['path'] ?? '' );
				if ( '' === $target_path || is_link( $target_path ) || is_link( dirname( $target_path ) ) || $this->is_excluded_filename( basename( $target_path ) ) ) {
					throw new \Exception( sprintf( 'Trusted owner target path for %s is invalid or a symlink.', $store_id ) );
				}

				// 1c. Verify SHA-256 checksum
				$expected_sha = (string) ( $store_entry['sha256'] ?? '' );
				$actual_sha   = hash_file( 'sha256', $staged_file );
				if ( '' === $expected_sha || ! hash_equals( $expected_sha, (string) $actual_sha ) ) {
					throw new \Exception( sprintf( 'SQLite SHA-256 checksum mismatch for %s.', $store_id ) );
				}

				// 1d. Verify SQLite integrity and role-specific schema before invoking owner callback
				$check = $this->verify_and_inspect_snapshot( $staged_file, $plugin_slug, $role );
				if ( ! $check['valid'] ) {
					throw new \Exception( sprintf( 'Staged SQLite validation failed for %s: %s', $store_id, $check['error'] ) );
				}

				// 1e. Require an explicit before_restore_callback on owner registration
				if ( empty( $owner_reg['before_restore_callback'] ) || ! is_callable( $owner_reg['before_restore_callback'] ) ) {
					throw new \Exception( sprintf( 'Owner registration for SQLite store %s does not provide a callable before_restore_callback.', $store_id ) );
				}

				$restore_plan[ $store_id ] = array(
					'store_id'    => $store_id,
					'store_entry' => $store_entry,
					'owner_reg'   => $owner_reg,
					'staged_file' => $real_staged,
					'target_path' => $target_path,
				);
			}

			// 1f. Batch Begin coordination hook (allows owners to establish cross-process maintenance barrier)
			$batch_begin = apply_filters( 'rms_backup_sqlite_restore_batch_begin', true, $manifest, $restore_plan );
			if ( is_wp_error( $batch_begin ) ) {
				throw new \Exception( $batch_begin->get_error_message() );
			}
			if ( true !== $batch_begin ) {
				throw new \Exception( 'SQLite restore batch was refused by rms_backup_sqlite_restore_batch_begin filter.' );
			}

			// 1g. Execute each store's before_restore_callback and require strict `true`
			foreach ( $restore_plan as $store_id => $plan ) {
				// A callback may pause its owner before throwing/refusing. Abort must
				// be offered to every attempted owner, not only successful callbacks.
				$entered_stores[ $store_id ] = $plan;
				$cb_res = call_user_func( $plan['owner_reg']['before_restore_callback'], $plan['store_entry'], $plan['staged_file'] );
				if ( is_wp_error( $cb_res ) ) {
					throw new \Exception( $cb_res->get_error_message() );
				}
				if ( true !== $cb_res ) {
					throw new \Exception( sprintf( 'Owner before_restore_callback for %s did not return explicit true.', $store_id ) );
				}
				do_action( 'rms_backup_before_sqlite_restore', $plan['store_entry'], $plan['staged_file'] );
			}

			// =========================================================================
			// PHASE 2: Authorised Restoration
			// =========================================================================
			foreach ( $restore_plan as $store_id => $plan ) {
				$staged_file = $plan['staged_file'];
				$target_path = $plan['target_path'];
				$target_dir  = dirname( $target_path );
				$owner_reg   = $plan['owner_reg'];

				// Only a directory created here is made private. An existing one belongs
				// to its owner: changing its mode or adding deny rules could break it.
				if ( ! is_dir( $target_dir ) ) {
					if ( ! wp_mkdir_p( $target_dir ) ) {
						throw new \Exception( 'Cannot create SQLite restore directory.' );
					}
					if ( ! @Local_Paths::set_permissions( $target_dir, 0700 ) ) {
						throw new \Exception( 'Cannot protect SQLite restore directory.' );
					}
					$this->ensure_directory_guards( $target_dir );
				}

				// If the owner provides a dedicated restore_callback (e.g. to merge monotonic LLM spend or perform online backup), use it
				if ( ! empty( $owner_reg['restore_callback'] ) && is_callable( $owner_reg['restore_callback'] ) ) {
					$r_res = call_user_func( $owner_reg['restore_callback'], $staged_file, $target_path, $plan['store_entry'] );
					if ( is_wp_error( $r_res ) ) {
						throw new \Exception( $r_res->get_error_message() );
					}
					if ( true !== $r_res ) {
						throw new \Exception( sprintf( 'Owner restore_callback for %s did not return explicit true.', $store_id ) );
					}
				} else {
					$this->restore_file( $staged_file, $target_path, $plan['store_entry'] );
				}

				$summary['restored_count']++;
				$summary['stores'][ $store_id ] = $target_path;

				if ( $logger ) {
					$logger->log( sprintf( 'SQLite store restored: %s -> %s', $store_id, $target_path ), 'SUCCESS' );
				}
			}

			// =========================================================================
			// PHASE 3: Post-Batch Completion Callbacks & Staged Cleanup (Only on full success)
			// =========================================================================
			foreach ( $restore_plan as $store_id => $plan ) {
				if ( ! empty( $plan['owner_reg']['after_restore_callback'] ) && is_callable( $plan['owner_reg']['after_restore_callback'] ) ) {
					$after_result = call_user_func( $plan['owner_reg']['after_restore_callback'], $plan['store_entry'], $plan['target_path'] );
					if ( is_wp_error( $after_result ) ) { throw new \RuntimeException( $after_result->get_error_message() ); }
					// Existing owners use void callbacks; only explicit failures reject.
					if ( false === $after_result ) { throw new \RuntimeException( 'Owner after_restore_callback reported failure.' ); }
				}
				do_action( 'rms_backup_after_sqlite_restore', $plan['store_entry'], $plan['target_path'] );
			}

			do_action( 'rms_backup_after_sqlite_restore_batch', $manifest, $summary );

			// Clean up staged files and manifest ONLY after the entire batch succeeded
			foreach ( $restore_plan as $plan ) {
				@Local_Paths::delete_file( $plan['staged_file'] );
			}
			@Local_Paths::delete_file( $manifest_path );
			@Local_Paths::remove_empty_directory( $sqlite_extract_root );

			return $summary;
		} catch ( \Throwable $error ) {
			$primary_error = $error;
			// Notify any stores that had already entered before_restore_callback before the batch aborted
			foreach ( $entered_stores as $entered_plan ) {
				if ( ! empty( $entered_plan['owner_reg']['abort_restore_callback'] ) && is_callable( $entered_plan['owner_reg']['abort_restore_callback'] ) ) {
					try {
						call_user_func( $entered_plan['owner_reg']['abort_restore_callback'], $entered_plan['store_entry'], $error );
					} catch ( \Throwable $ignored ) {
						// Ignore secondary abort errors
					}
				}
			}
			// Preserve all staged files and sqlite-manifest.json on failure for recovery/inspection
			try { do_action( 'rms_backup_sqlite_restore_batch_failed', $manifest, $error, array_keys( $entered_stores ) ); }
			catch ( \Throwable $secondary_error ) { /* Preserve the restore error; barrier release still runs. */ }
			throw $error;
		} finally {
			$this->release_restore_lock( $lock_fp, $primary_error );
		}
	}

	/** Open only a regular single-link lock inode, then validate path/descriptor identity. */
	private function acquire_restore_lock( string $path ) {
		clearstatcache( true, $path );
		if ( is_link( $path ) || ( file_exists( $path ) && ! is_file( $path ) ) ) { throw new \RuntimeException( 'Unsafe SQLite restore lock file.' ); }
		$fp = @fopen( $path, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
		if ( ! is_resource( $fp ) ) { throw new \RuntimeException( 'Cannot open SQLite restore lock file.' ); }
		try {
			$opened = fstat( $fp ); clearstatcache( true, $path ); $current = @lstat( $path );
			if ( ! $opened || ! $current || ( $opened['mode'] & 0170000 ) !== 0100000 || $opened['nlink'] !== 1
				|| $opened['ino'] !== $current['ino'] || $opened['dev'] !== $current['dev'] || is_link( $path ) ) {
				throw new \RuntimeException( 'SQLite restore lock inode changed or is not exclusive.' );
			}
			if ( ! @flock( $fp, LOCK_EX | LOCK_NB ) ) { throw new \RuntimeException( 'Could not acquire exclusive SQLite restore maintenance barrier lock.' ); }
			if ( ! Local_Paths::set_permissions( $path, 0600 ) ) { throw new \RuntimeException( 'Cannot protect SQLite restore lock.' ); }
			return $fp;
		} catch ( \Throwable $error ) { $this->release_restore_lock( $fp, $error ); throw $error; }
	}

	/** Attempt unlock and close independently without replacing an earlier failure. */
	private function release_restore_lock( $fp, ?\Throwable $primary ): void {
		$failure = null;
		try { if ( is_resource( $fp ) && ! @flock( $fp, LOCK_UN ) ) { throw new \RuntimeException( 'Cannot release SQLite restore lock.' ); } }
		catch ( \Throwable $error ) { $failure = $error; }
		try { if ( is_resource( $fp ) && ! @fclose( $fp ) ) { throw new \RuntimeException( 'Cannot close SQLite restore lock.' ); } } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
		catch ( \Throwable $error ) { $failure = $failure ?? $error; }
		if ( $primary === null && $failure !== null ) { throw $failure; }
	}

	/** Verify the actual copied inode before touching live sidecars or publishing it. */
	private function restore_file( string $staged, string $target, array $entry ): void {
		$temporary = $target . '.restore-' . wp_generate_password( 12, false ) . '.tmp';
		$fp = null; $owned = false; $primary = null;
		try {
			$fp = @fopen( $temporary, 'x' ); $owned = is_resource( $fp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			if ( ! $owned ) { throw new \RuntimeException( 'Cannot exclusively create SQLite restore output.' ); }
			$closed = fclose( $fp ); $fp = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			if ( ! $closed || ! Local_Paths::set_permissions( $temporary, 0600 ) ) { throw new \RuntimeException( 'Cannot protect SQLite restore output.' ); }
			if ( ! @copy( $staged, $temporary ) ) { throw new \RuntimeException( 'Cannot copy staged SQLite restore output.' ); }
			clearstatcache( true, $temporary );
			$actual = hash_file( 'sha256', $temporary );
			if ( ! is_string( $actual ) || ! hash_equals( (string) $entry['sha256'], $actual ) ) { throw new \RuntimeException( 'Copied SQLite restore output checksum mismatch.' ); }
			if ( ! Local_Paths::set_permissions( $temporary, 0600 ) ) { throw new \RuntimeException( 'Cannot protect copied SQLite restore output.' ); }
			self::prepare_restore_sidecars( $target );
			if ( is_link( $target ) || ! @rename( $temporary, $target ) ) { throw new \RuntimeException( 'Cannot publish SQLite restore output.' ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
			$owned = false;
		} catch ( \Throwable $error ) { $primary = $error; throw $error; }
		finally {
			$cleanup = null;
			try { if ( is_resource( $fp ) && ! fclose( $fp ) ) { throw new \RuntimeException( 'Cannot close SQLite restore output.' ); } } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- SQLite snapshot files: exclusive creation, header validation, flock() and atomic publish; WP_Filesystem has no equivalent.
			catch ( \Throwable $error ) { $cleanup = $error; }
			try { if ( $owned && ( is_file( $temporary ) || is_link( $temporary ) ) && ! Local_Paths::delete_file( $temporary ) ) { throw new \RuntimeException( 'Cannot remove SQLite restore output.' ); } }
			catch ( \Throwable $error ) { $cleanup = $cleanup ?? $error; }
			if ( $cleanup !== null ) { throw new \RuntimeException( 'Private SQLite restore output cleanup failed.', 0, $primary ?? $cleanup ); } // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
		}
	}

	/**
	 * Ensure .htaccess, web.config, and index.php exist in a SQLite storage directory
	 * without touching any existing exposure-canary-*.sqlite3 files.
	 *
	 * @param string $dir Directory path.
	 * @return void
	 */
	/** Require checkpointed, quiesced storage before replacing its main file. */
	private static function prepare_restore_sidecars( string $target ): void {
		// Validate all entries before removing any: a failed rename must not lose live WAL data.
		foreach ( array( '-wal', '-shm', '-journal' ) as $suffix ) {
			$path = $target . $suffix;
			clearstatcache( true, $path );
			if ( is_link( $path ) || ( file_exists( $path ) && ! is_file( $path ) ) ) {
				throw new \RuntimeException( 'SQLite restore sidecar is not a regular file.' );
			}
			if ( is_file( $path ) && '-shm' !== $suffix ) {
				$size = filesize( $path );
				if ( false === $size || 0 !== $size ) {
					throw new \RuntimeException( 'SQLite owner must checkpoint and close WAL/journal before restore.' );
				}
			}
		}
		foreach ( array( '-wal', '-shm', '-journal' ) as $suffix ) {
			$path = $target . $suffix;
			if ( is_file( $path ) && ! @Local_Paths::delete_file( $path ) ) {
				throw new \RuntimeException( 'Cannot remove quiesced SQLite restore sidecar.' );
			}
		}
	}

	private function ensure_directory_guards( $dir ) {
		if ( ! class_exists( Storage_Locator::class ) ) {
			require_once __DIR__ . '/class-storage-locator.php';
		}
		if ( ! Storage_Locator::ensure_directory_permissions( $dir ) ) {
			throw new \RuntimeException( 'Cannot configure private SQLite storage guards.' );
		}
	}
}
