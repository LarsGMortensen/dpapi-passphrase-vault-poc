<?php
declare(strict_types=1);
/*
 * DPAPI Passphrase Vault PoC
 *
 * Copyright (c) 2026-present Lars Grove Mortensen
 *
 * Licensed under the MIT License.
 * See LICENSE for the full license text.
 *
 * This file is part of an educational proof of concept. It is not production
 * vault software and must not be exposed on a public web server.
 */


/*
 * DPAPI Passphrase Vault PoC
 *
 * Diagnostic script for verifying PHP sodium support in the current runtime.
 *
 * Purpose:
 * - Confirms that the sodium extension is loaded.
 * - Confirms that the required password hashing and encryption functions exist.
 * - Prints the active PHP version, SAPI, and php.ini path.
 *
 * Notes:
 * - PHP CLI and PHP through HTTP/FastCGI may use different php.ini files.
 * - A successful CLI check does not guarantee that sodium is enabled for HTTP.
 * - This script is diagnostic only and does not read, write, encrypt, decrypt,
 *   or expose vault secrets.
 *
 * Security:
 * - Use only in trusted local development environments.
 * - Do not expose this script on a public web server.
 */
header('Content-Type: text/plain; charset=utf-8');

echo 'PHP_VERSION: ' . PHP_VERSION . "\n";
echo 'PHP_SAPI: ' . PHP_SAPI . "\n";
echo 'sodium loaded: ' . (extension_loaded('sodium') ? 'yes' : 'no') . "\n";
echo 'sodium_crypto_pwhash: ' . (function_exists('sodium_crypto_pwhash') ? 'yes' : 'no') . "\n";
echo 'OPSLIMIT_MODERATE: ' . (defined('SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE') ? (string) constant('SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE') : 'missing') . "\n";
echo 'MEMLIMIT_MODERATE: ' . (defined('SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE') ? (string) constant('SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE') : 'missing') . "\n";

$ini = php_ini_loaded_file();
echo 'php.ini: ' . ($ini !== false ? $ini : '(none)') . "\n";