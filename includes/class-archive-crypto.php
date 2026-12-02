<?php
namespace RMS_Backup;

if (!defined('ABSPATH')) {
    exit;
}
require_once __DIR__ . '/class-local-paths.php';

/**
 * Class Archive_Crypto
 *
 * Implements chunked streaming authenticated encryption and decryption for backup archives
 * using native PHP ext-sodium (crypto_secretstream_xchacha20poly1305) and PBKDF2-HMAC-SHA256 key derivation.
 *
 * Header structure (65 bytes):
 * - Magic (8 bytes): "WPBPENC1"
 * - KDF ID (1 byte): 0x01 (PBKDF2-HMAC-SHA256, 100,000 iterations)
 * - Salt (32 bytes): random cryptographic salt
 * - Stream Header (24 bytes): sodium secretstream header
 *
 * Stream format:
 * - Chunk length (4 bytes unsigned long, big-endian)
 * - Encrypted chunk ciphertext (XChaCha20-Poly1305 authenticated chunk)
 */
class Archive_Crypto {
    public const MAGIC = 'WPBPENC1';
    public const KDF_PBKDF2_SHA256 = 1;
    public const CHUNK_SIZE = 65536; // 64 KB
    public const PBKDF2_ITERATIONS = 100000;

    /**
     * Checks whether ext-sodium is available and secretstream functions are present.
     *
     * @return bool
     */
    public static function is_available(): bool {
        return extension_loaded('sodium') &&
               function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_push') &&
               function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_pull');
    }

    /**
     * Alias for is_available().
     *
     * @return bool
     */
    public static function is_supported(): bool {
        return self::is_available();
    }

    /**
     * Inspects a file's first 8 bytes to determine if it is a WP Backup Pro encrypted archive.
     *
     * @param string $path Path to file.
     * @return bool
     */
    public static function is_encrypted_file(string $path): bool {
        if (!file_exists($path) || filesize($path) < 65) {
            return false;
        }

        // Read only the 8-byte signature, never the whole archive part.
        return @file_get_contents($path, false, null, 0, 8) === self::MAGIC;
    }

    /**
     * Retrieves the configured encryption passphrase from constants or environment variables.
     * Never stores passphrases in the WordPress database.
     *
     * @return string|null
     */
    public static function get_passphrase(): ?string {
        if (defined('RMS_BACKUP_ENCRYPTION_PASSPHRASE') && constant('RMS_BACKUP_ENCRYPTION_PASSPHRASE') !== '') {
            return (string) constant('RMS_BACKUP_ENCRYPTION_PASSPHRASE');
        }
        if (defined('RMS_BACKUP_ENCRYPTION_KEY') && constant('RMS_BACKUP_ENCRYPTION_KEY') !== '') {
            return (string) constant('RMS_BACKUP_ENCRYPTION_KEY');
        }
        $env = getenv('WPBP_ENCRYPTION_PASSPHRASE');
        if ($env !== false && $env !== '') {
            return (string) $env;
        }
        return null;
    }

    /**
     * Derives a 32-byte symmetric key from a passphrase and salt using PBKDF2-HMAC-SHA256.
     *
     * @param string $passphrase
     * @param string $salt 32-byte salt
     * @return string 32-byte raw binary key
     */
    public static function derive_key(string $passphrase, string $salt): string {
        return hash_pbkdf2('sha256', $passphrase, $salt, self::PBKDF2_ITERATIONS, 32, true);
    }

    /**
     * Verifies that a passphrase can decrypt a specific encrypted file, or tests runtime round-trip if only passphrase provided.
     *
     * @param string $path_or_passphrase File path (if 2 args) or passphrase (if 1 arg).
     * @param string|null $passphrase
     * @return bool
     */
    public static function verify_passphrase(string $path_or_passphrase, ?string $passphrase = null): bool {
        if ($passphrase !== null) {
            // Verifying against a specific file
            $file_path = $path_or_passphrase;
            if (!self::is_available() || strlen($passphrase) < 8 || !self::is_encrypted_file($file_path)) {
                return false;
            }

            $fp = @fopen($file_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            if (!$fp) {
                return false;
            }

            try {
                $hdr = fread($fp, 65); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
                if (strlen($hdr) < 65 || substr($hdr, 0, 8) !== self::MAGIC || ord($hdr[8]) !== self::KDF_PBKDF2_SHA256) {
                    return false;
                }
                $salt = substr($hdr, 9, 32);
                $stream_header = substr($hdr, 41, 24);
                $key = self::derive_key($passphrase, $salt);
                $init_pull = @sodium_crypto_secretstream_xchacha20poly1305_init_pull($stream_header, $key);
                if ($init_pull === false) {
                    return false;
                }
                $state = $init_pull;

                $len_bin = fread($fp, 4); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
                if ($len_bin === false || strlen($len_bin) < 4) {
                    return false;
                }
                $chunk_len = unpack('N', $len_bin)[1];
                if ($chunk_len < SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES || $chunk_len > self::CHUNK_SIZE + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES) {
                    return false;
                }
                $encrypted_chunk = fread($fp, $chunk_len); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.

                if (strlen($encrypted_chunk) !== $chunk_len) {
                    return false;
                }

                $pull_res = @sodium_crypto_secretstream_xchacha20poly1305_pull($state, $encrypted_chunk);
                return is_array($pull_res);
            } catch (\Throwable $e) {
                return false;
            } finally {
                if (is_resource($fp)) { fclose($fp); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            }
        }

        // 1-arg: test round-trip on synthetic block
        $pass = $path_or_passphrase;
        if (!self::is_available() || strlen($pass) < 8) {
            return false;
        }

        $temporary = []; $verified = false;
        try {
            $test_payload = 'wpbp_rt_check_' . bin2hex(random_bytes(16));
            foreach (['wpbp_rt_in_', 'wpbp_rt_enc_', 'wpbp_rt_out_'] as $prefix) {
                $path = Local_Paths::private_temporary_file($prefix);
                if ($path === false) { throw new \RuntimeException('Cannot allocate encryption self-test file.'); }
                $temporary[] = $path;
                if (!Local_Paths::set_permissions($path, 0600)) { throw new \RuntimeException('Cannot protect encryption self-test file.'); }
            }
            [$tmp_in, $tmp_enc, $tmp_out] = $temporary;
            if (file_put_contents($tmp_in, $test_payload) !== strlen($test_payload)) {
                throw new \RuntimeException('Cannot write encryption self-test payload.');
            }
            self::encrypt_file($tmp_in, $tmp_enc, $pass);
            self::decrypt_file($tmp_enc, $tmp_out, $pass);
            $recovered = @file_get_contents($tmp_out);
            $verified = is_string($recovered) && hash_equals($test_payload, $recovered);
        } catch (\Throwable $e) {
            $verified = false;
        } finally {
            foreach ($temporary as $path) {
                try {
                    if ((file_exists($path) || is_link($path)) && !Local_Paths::delete_file($path)) { $verified = false; }
                } catch (\Throwable $cleanup_error) { $verified = false; }
            }
        }
        return $verified;
    }

    /**
     * Encrypts a source file to a destination file using streaming AEAD.
     *
     * @param string $source_path
     * @param string $dest_path
     * @param string $passphrase
     * @throws \RuntimeException If sodium is missing or file operations fail.
     * @throws \InvalidArgumentException If passphrase is invalid.
     */
    public static function encrypt_file(string $source_path, string $dest_path, string $passphrase): void {
        self::publish_stream($source_path, $dest_path, $passphrase, 'encrypt_stream');
    }

    /** Private same-directory output; a failed operation never truncates a prior copy. */
    private static function publish_stream(string $source, string $destination, string $passphrase, string $operation): void {
        $parent = realpath(dirname($destination));
        if ($parent === false || is_link($destination) || is_dir($destination) || (file_exists($destination) && realpath($source) === realpath($destination))) {
            throw new \RuntimeException('Invalid archive stream destination.');
        }
        $temporary = tempnam($parent, '.wpbp-crypto-');
        if ($temporary === false) { throw new \RuntimeException('Cannot create archive stream output.'); }
        $published = false; $primary = null;
        try {
            if (dirname($temporary) !== $parent || !Local_Paths::set_permissions($temporary, 0600)) { throw new \RuntimeException('Cannot protect archive stream output.'); }
            self::$operation($source, $temporary, $passphrase);
            if (is_link($destination) || is_dir($destination) || !rename($temporary, $destination)) { throw new \RuntimeException('Cannot publish archive stream output.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory publish of a completed private temporary file; WP_Filesystem::move() is not atomic.
            $published = true;
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally {
            // After rename the old pathname is no longer owned by this operation.
            if (!$published && (is_file($temporary) || is_link($temporary))) {
                try {
                    if (!Local_Paths::delete_file($temporary)) { throw new \RuntimeException('Cannot remove private archive temporary output.'); }
                } catch (\Throwable $cleanup_error) {
                    throw new \RuntimeException('Private archive temporary output cleanup failed.', 0, $primary ?? $cleanup_error); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
                }
            }
        }
    }

    /** Require every output byte, including headers, to reach the stream. */
    private static function write_bytes($output, string $bytes): void {
        $offset = 0;
        while ($offset < strlen($bytes)) {
            $written = fwrite($output, substr($bytes, $offset)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            if ($written === false || $written === 0) { throw new \RuntimeException('Archive stream write failed.'); }
            $offset += $written;
        }
    }

    /** Close every descriptor without replacing the original operation failure. */
    private static function close_streams(array $streams, ?\Throwable $primary): void {
        $failure = null;
        foreach ($streams as $stream) {
            try {
                if (is_resource($stream) && !fclose($stream)) { throw new \RuntimeException('Cannot close archive stream.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            } catch (\Throwable $error) { $failure = $failure ?? $error; }
        }
        if ($primary === null && $failure !== null) { throw $failure; }
    }

    private static function encrypt_stream(string $source_path, string $dest_path, string $passphrase): void {
        if (!self::is_available()) {
            throw new \RuntimeException(__('Sodium PHP extension (ext-sodium) is required for archive encryption.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        if (strlen($passphrase) < 8) {
            throw new \InvalidArgumentException(__('Encryption passphrase must be at least 8 characters.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $in = @fopen($source_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$in) {
            throw new \RuntimeException(sprintf(/* translators: Source filename. */ __('Failed to open source file for encryption: %s', 'rms-backup'), basename($source_path))); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $out = null; $primary = null;
        try {
        $out = @fopen($dest_path, 'wb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$out) {
            throw new \RuntimeException(sprintf(/* translators: Destination filename. */ __('Failed to open destination file for encryption: %s', 'rms-backup'), basename($dest_path)));
        }

        $salt = random_bytes(32);
        $key = self::derive_key($passphrase, $salt);

        [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($key);

        self::write_bytes($out, self::MAGIC . chr(self::KDF_PBKDF2_SHA256) . $salt . $header);
        $chunk = fread($in, self::CHUNK_SIZE); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if ($chunk === false || ($chunk === '' && !feof($in))) { throw new \RuntimeException('Cannot read archive encryption source.'); }
        do {
            $next = fread($in, self::CHUNK_SIZE); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            if ($next === false || ($next === '' && !feof($in))) { throw new \RuntimeException('Cannot read archive encryption source.'); }
            $is_final = $next === '' && feof($in);
            $tag = $is_final ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
            $encrypted_chunk = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, '', $tag);
            self::write_bytes($out, pack('N', strlen($encrypted_chunk)) . $encrypted_chunk);
            $chunk = $next;
        } while (!$is_final);
        if (!fflush($out)) { throw new \RuntimeException('Cannot flush encrypted archive.'); }
        $closed = fclose($out); $out = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$closed) { throw new \RuntimeException('Cannot close encrypted archive.'); }
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::close_streams([$in, $out], $primary); }
    }

    /**
     * Decrypts an encrypted archive file to a destination plaintext file using streaming AEAD.
     *
     * @param string $source_path
     * @param string $dest_path
     * @param string $passphrase
     * @throws \RuntimeException If validation or decryption fails.
     */
    public static function decrypt_file(string $source_path, string $dest_path, string $passphrase): void {
        self::publish_stream($source_path, $dest_path, $passphrase, 'decrypt_stream');
    }

    private static function decrypt_stream(string $source_path, string $dest_path, string $passphrase): void {
        if (!self::is_available()) {
            throw new \RuntimeException(__('Sodium PHP extension (ext-sodium) is required for archive decryption.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }
        if ($passphrase === '') {
            throw new \RuntimeException(__('Decryption passphrase cannot be empty.', 'rms-backup')); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $in = @fopen($source_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$in) {
            throw new \RuntimeException(sprintf(/* translators: Encrypted filename. */ __('Failed to open encrypted file: %s', 'rms-backup'), basename($source_path))); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain exception data; JSON/HTML/CLI sinks escape at output. See docs/plugin-check-exception-annotations.md.
        }

        $out = null; $primary = null;
        try {
        $magic = fread($in, 8); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if ($magic !== self::MAGIC) {
            throw new \RuntimeException(__('Invalid encrypted archive: Missing WPBPENC1 header.', 'rms-backup'));
        }

        $kdf_byte = fread($in, 1); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (strlen($kdf_byte) !== 1 || ord($kdf_byte) !== self::KDF_PBKDF2_SHA256) {
            throw new \RuntimeException(__('Unsupported KDF algorithm identifier in encrypted archive.', 'rms-backup'));
        }

        $salt = fread($in, 32); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (strlen($salt) !== 32) {
            throw new \RuntimeException(__('Corrupted archive header: Invalid salt length.', 'rms-backup'));
        }

        $header = fread($in, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (strlen($header) !== SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES) {
            throw new \RuntimeException(__('Corrupted archive header: Invalid stream header length.', 'rms-backup'));
        }

        $key = self::derive_key($passphrase, $salt);

        try {
            $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($header, $key);
        } catch (\Throwable $e) {
            throw new \RuntimeException(__('Failed to initialize decryption stream (incorrect passphrase or corrupted header).', 'rms-backup'));
        }

        $out = @fopen($dest_path, 'wb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$out) {
            throw new \RuntimeException(sprintf(/* translators: Destination filename. */ __('Failed to open destination file for decryption: %s', 'rms-backup'), basename($dest_path)));
        }

        $is_final = false;
        while (!feof($in) && !$is_final) {
            $len_bin = fread($in, 4); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            if ($len_bin === false || strlen($len_bin) === 0) {
                break;
            }
            if (strlen($len_bin) < 4) {
                throw new \RuntimeException(__('Corrupted archive: Incomplete chunk length prefix.', 'rms-backup'));
            }

            $chunk_len = unpack('N', $len_bin)[1];
            if ($chunk_len < SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES || $chunk_len > self::CHUNK_SIZE + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES) {
                throw new \RuntimeException('Invalid encrypted archive chunk length.');
            }
            $encrypted_chunk = fread($in, $chunk_len); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
            if (strlen($encrypted_chunk) !== $chunk_len) {
                throw new \RuntimeException(__('Corrupted archive: Incomplete chunk data.', 'rms-backup'));
            }

            $pull_res = false;
            try {
                $pull_res = @sodium_crypto_secretstream_xchacha20poly1305_pull($state, $encrypted_chunk);
            } catch (\Throwable $e) {
                $pull_res = false;
            }

            if (!is_array($pull_res)) {
                throw new \RuntimeException(__('Decryption failed: Incorrect passphrase or corrupted archive data.', 'rms-backup'));
            }

            [$chunk, $tag] = $pull_res;

            self::write_bytes($out, $chunk);
            if ($tag === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL) {
                $is_final = true;
            }
        }

        if (!$is_final) {
            throw new \RuntimeException(__('Decryption incomplete: Archive stream ended before FINAL chunk.', 'rms-backup'));
        }
        if (fread($in, 1) !== '') { throw new \RuntimeException('Unexpected data after final encrypted archive chunk.'); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!fflush($out)) { throw new \RuntimeException('Cannot flush decrypted archive.'); }
        $closed = fclose($out); $out = null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Chunked libsodium secretstream over archive parts that can be several GB; WP_Filesystem has no streaming API.
        if (!$closed) { throw new \RuntimeException('Cannot close decrypted archive.'); }
        } catch (\Throwable $error) { $primary = $error; throw $error; }
        finally { self::close_streams([$in, $out], $primary); }
    }
}
