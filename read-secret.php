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
 

/**
 * DPAPI Passphrase Vault PoC - READ.
 *
 * Read flow:
 *   vault file
 *     -> DPAPI LocalMachine unprotect       (any on-host process can do this)
 *     -> parse inner blob (metadata + ciphertext)
 *     -> user supplies passphrase
 *     -> Argon2id derives key
 *     -> XChaCha20-Poly1305 decrypt (metadata bound as additional data)
 *     -> verify == expected PoC secret; raw secret NOT printed by default
 *
 * The "money shot" of this PoC is the gap between two reported steps:
 *   "DPAPI unprotect : yes"   -> reachable by any local process
 *   "Inner AEAD decrypt : ?"  -> requires the human passphrase
 * That gap is the entire value the passphrase layer adds over plain DPAPI.
 *
 * Does NOT protect against keylogging, memory scraping during an active
 * operation, or a fully compromised machine/process. Local single-dev vault,
 * not an enterprise HSM.
 *
 * Real implementation invariants:
 * - Controllers must never read, receive, log, flash, store, or return raw secrets.
 * - Controllers may collect a passphrase for high-risk operations and pass it to
 *   an Operation, but they must not unwrap vault entries themselves.
 * - Operations request purpose-specific credentials from a dedicated service.
 * - A dedicated vault service performs unwrap/decrypt and returns plaintext only to the
 *   immediate trusted caller that needs it for the current operation.
 * - Plaintext secrets must be used immediately and never returned to UI,
 *   templates, logs, sessions, flash messages, exceptions, or command output.
 * - The pre-decrypt secret_id is only a lookup hint. Any security-relevant
 *   routing or operation/secret authorization must be validated after successful
 *   AEAD decrypt.
 */

const EXPECTED_SECRET = 'not-a-real-secret-demo-value';
const DPAPI_SCOPE     = 'LocalMachine';

// Print the decrypted secret? Default false on purpose. Flip ONLY for local
// debugging; never leave this true in anything that touches real secrets.
const DEBUG_PRINT_SECRET = false;

// KDF sanity bounds: refuse pathological params from a tampered metadata block
// before attempting the (expensive) derivation.
const KDF_MEM_MAX = 1073741824; // 1 GiB
const KDF_OPS_MAX = 16;

// Expected public-metadata field values. Validated PRE-decrypt as fail-fast /
// format hygiene and to avoid running the costly KDF on an obviously wrong file.
// NOTE: these fields are UNAUTHENTICATED until the AEAD decrypt succeeds; the
// AEAD tag remains the only integrity check. Rejecting here only improves
// diagnostics and catches a wrong/old vault file early.
const EXPECTED_FORMAT     = 'dpapi-passphrase-vault-poc-secret';
const EXPECTED_VERSION    = 1;
const EXPECTED_PROTECTION = 'dpapi-localmachine+xchacha20poly1305-argon2id';
const EXPECTED_KDF        = 'argon2id';
const EXPECTED_CIPHER     = 'xchacha20poly1305-ietf';
const EXPECTED_SECRET_ID  = 'poc/test-secret';

const ACL_BUILTIN_USERS_SID = 'S-1-5-32-545';
const ACL_AUTH_USERS_SID    = 'S-1-5-11';
const ACL_EVERYONE_SID      = 'S-1-1-0';

const ACL_EXTRA_ALLOWED_SIDS = [
	// 'S-1-5-21-0000000000-0000000000-0000000000-1001', // Example: DESKTOP\developer
];

const ACL_BROAD_PRINCIPAL_PATTERNS = [
	'builtin\\users', 'builtin\\brugere',
	'authenticated users', 'godkendte brugere',
	'everyone', 'alle',
	ACL_BUILTIN_USERS_SID, ACL_AUTH_USERS_SID, ACL_EVERYONE_SID,
];

$helperPath = __DIR__ . DIRECTORY_SEPARATOR . 'dpapi-helper.ps1';

// --- Environment / process helpers (duplicated; self-contained PoC) ---------

function dpapi_passphrase_vault_poc_path(): string {
	$programData = getenv('ProgramData');
	if ($programData === false || trim($programData) === '') {
		$programData = 'C:\\ProgramData';
	}
	return $programData
		. DIRECTORY_SEPARATOR . 'DPAPIPassphraseVaultPoC'
		. DIRECTORY_SEPARATOR . 'poc'
		. DIRECTORY_SEPARATOR . 'secret.dpapi';
}

/**
 * @param list<string> $cmd
 * @return array{exit: int, stdout: string, stderr: string}
 */
function run_process(array $cmd, string $stdinBytes = ''): array {
	$descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
	$proc = proc_open($cmd, $descriptors, $pipes);
	if (!is_resource($proc)) {
		return ['exit' => -1, 'stdout' => '', 'stderr' => 'Failed to start process: ' . implode(' ', $cmd)];
	}
	if ($stdinBytes !== '') {
		fwrite($pipes[0], $stdinBytes);
	}
	fclose($pipes[0]);
	$stdout = (string) stream_get_contents($pipes[1]);
	$stderr = (string) stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	$exit = proc_close($proc);
	return ['exit' => is_int($exit) ? $exit : -1, 'stdout' => $stdout, 'stderr' => $stderr];
}

/** @return array{0: string, 1: string} */
function windows_identity(): array {
	$result = run_process(['whoami', '/user', '/fo', 'csv', '/nh']);
	if ($result['exit'] !== 0 || trim($result['stdout']) === '') {
		$reason = trim($result['stderr']) !== '' ? trim($result['stderr']) : 'whoami returned no output';
		return ['(unknown - ' . $reason . ')', '(unknown)'];
	}
	$parts = str_getcsv(trim($result['stdout']));
	return [$parts[0] ?? '(unknown)', $parts[1] ?? '(unknown)'];
}

function service_account_warning(string $sid): ?string {
	return match ($sid) {
		'S-1-5-18' => 'Running as LocalSystem (SYSTEM).',
		'S-1-5-19' => 'Running as LocalService.',
		'S-1-5-20' => 'Running as NetworkService.',
		default    => null,
	};
}

function is_valid_sid(string $sid): bool {
	return (bool) preg_match('/^S-\d-\d+(?:-\d+)+$/', $sid);
}

function is_broad_sid(string $sid): bool {
	return in_array($sid, [ACL_BUILTIN_USERS_SID, ACL_AUTH_USERS_SID, ACL_EVERYONE_SID], true);
}

function print_extra_allowed_sids(): void {
	if (ACL_EXTRA_ALLOWED_SIDS === []) {
		echo "Extra allowed SIDs  : (none)\n";
		return;
	}
	echo 'Extra allowed SIDs  : ' . implode(', ', ACL_EXTRA_ALLOWED_SIDS) . "\n";
	foreach (ACL_EXTRA_ALLOWED_SIDS as $sid) {
		if (!is_valid_sid($sid)) {
			echo 'ACL warning (configuration): invalid extra SID configured: ' . $sid . "\n";
		} elseif (is_broad_sid($sid)) {
			echo 'ACL warning (configuration): broad extra SID configured: ' . $sid . "\n";
		}
	}
}

/** @return list<string> */
function broad_acl_lines(string $output): array {
	$lines = [];
	foreach (preg_split('/\R/', $output) ?: [] as $line) {
		$trimmed = trim($line);
		$lower   = strtolower($trimmed);
		if ($trimmed === '' || str_contains($lower, 'successfully processed') || str_contains($lower, '(deny)')) {
			continue;
		}
		foreach (ACL_BROAD_PRINCIPAL_PATTERNS as $pattern) {
			if (str_contains($lower, strtolower($pattern))) {
				$lines[] = $trimmed;
				break;
			}
		}
	}
	return array_values(array_unique($lines));
}

function print_acl_status(string $path, string $label): bool {
	if (PHP_OS_FAMILY !== 'Windows') {
		echo 'ACL status (' . $label . ") : WARNING - skipped; not on Windows.\n";
		return false;
	}
	$result = run_process(['icacls', $path]);
	if ($result['exit'] !== 0) {
		$details = trim($result['stderr']) !== '' ? trim($result['stderr']) : trim($result['stdout']);
		echo 'ACL status (' . $label . ') : WARNING - icacls failed. ' . ($details !== '' ? $details : '(no output)') . "\n";
		return false;
	}
	$broadLines = broad_acl_lines($result['stdout'] . "\n" . $result['stderr']);
	if ($broadLines === []) {
		echo 'ACL status (' . $label . ") : OK - no broad Users/Authenticated Users/Everyone ACEs.\n";
		return true;
	}
	echo 'ACL status (' . $label . ") : WARNING - broad allow ACEs found.\n";
	foreach ($broadLines as $line) {
		echo 'ACL warning (' . $label . '): ' . $line . "\n";
	}
	return false;
}

/** @throws RuntimeException */
function run_dpapi_helper(string $helperPath, string $mode, string $scope, string $stdinBytes): string {
	$cmd = [
		'powershell.exe', '-NoProfile', '-NonInteractive',
		'-ExecutionPolicy', 'Bypass', '-File', $helperPath,
		'-Mode', $mode, '-Scope', $scope,
	];
	$result = run_process($cmd, $stdinBytes);
	if ($result['exit'] !== 0) {
		throw new RuntimeException(sprintf(
			'DPAPI helper failed (exit %d): %s',
			$result['exit'],
			trim($result['stderr']) !== '' ? trim($result['stderr']) : '(no stderr)'
		));
	}
	return $result['stdout'];
}

// --- Passphrase acquisition (mirror of write-secret.php) --------------------

function obtain_passphrase(string $action): string {
	if (PHP_SAPI === 'cli') {
		fwrite(STDERR, 'Enter DPAPI Passphrase Vault PoC unlock phrase (will echo on Windows console): ');
		$line = fgets(STDIN);
		return $line === false ? '' : rtrim($line, "\r\n");
	}
	$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
	$phrase = (string) ($_POST['passphrase'] ?? '');
	if ($method === 'POST' && $phrase !== '') {
		return $phrase;
	}
	http_render_form_and_exit($action);
}

function http_render_form_and_exit(string $action): never {
	header('Content-Type: text/html; charset=utf-8');
	$safeAction = htmlspecialchars($action, ENT_QUOTES, 'UTF-8');
	echo "<!doctype html><meta charset=utf-8><title>DPAPI Passphrase Vault PoC</title>";
	echo "<h1>DPAPI Passphrase Vault PoC DPAPI (read)</h1>";
	echo "<form method=post action=\"{$safeAction}\" autocomplete=off>";
	echo "<p>DPAPI Passphrase Vault PoC unlock phrase: <input type=password name=passphrase autocomplete=off autofocus></p>";
	echo "<p><button type=submit>Submit</button></p></form>";
	exit(0);
}

// --- Inner crypto layer -----------------------------------------------------

/**
 * Decrypt the inner blob using the verbatim stored metadata as AEAD additional
 * data. Returns the plaintext, or null on any failure (wrong passphrase OR
 * tampered payload - indistinguishable by design).
 *
 * @param-out bool $dpapiInnerParsed Set true once the inner structure parsed.
 */
function decrypt_inner_blob(string $innerJson, string $passphrase, ?string &$failReason): ?string {
	$failReason = null;

	$arr = json_decode($innerJson, true);
	if (!is_array($arr) || !isset($arr['meta_b64'], $arr['ct_b64'])) {
		$failReason = 'inner blob is not in the expected format';
		return null;
	}

	// VERBATIM metadata bytes = the exact AEAD additional data used at write time.
	// We never reconstruct this from parsed fields (that would risk type drift).
	$metaJson = base64_decode((string) $arr['meta_b64'], true);
	$cipher   = base64_decode((string) $arr['ct_b64'], true);
	if ($metaJson === false || $cipher === false) {
		$failReason = 'inner blob base64 fields are corrupt';
		return null;
	}

	$meta = json_decode($metaJson, true);
	if (!is_array($meta) || !isset(
		$meta['format'], $meta['version'], $meta['protection'], $meta['kdf'],
		$meta['cipher'], $meta['secret_id'], $meta['salt'], $meta['nonce'],
		$meta['kdf_ops'], $meta['kdf_mem']
	)) {
		$failReason = 'metadata is missing required fields';
		return null;
	}

	// Fail-fast format hygiene (pre-decrypt, unauthenticated; AEAD tag is the
	// real integrity check). Reject obviously-wrong files before the costly KDF.
	if ($meta['format'] !== EXPECTED_FORMAT) {
		$failReason = 'unexpected format field';
		return null;
	}
	if ((int) $meta['version'] !== EXPECTED_VERSION) {
		$failReason = 'unsupported version';
		return null;
	}
	if ($meta['protection'] !== EXPECTED_PROTECTION) {
		$failReason = 'unexpected protection field';
		return null;
	}
	if ($meta['kdf'] !== EXPECTED_KDF || $meta['cipher'] !== EXPECTED_CIPHER) {
		$failReason = 'unexpected kdf/cipher field';
		return null;
	}
	// PoC-only: diagnostic catch of the wrong vault entry. NOT a security
	// boundary - secret_id is AEAD-bound, so a flipped value already fails
	// decrypt. In a real vault implementation, route on secret_id only AFTER decrypt succeeds.
	if ($meta['secret_id'] !== EXPECTED_SECRET_ID) {
		$failReason = 'secret_id mismatch (wrong vault entry for this PoC)';
		return null;
	}

	$salt    = base64_decode((string) $meta['salt'], true);
	$nonce   = base64_decode((string) $meta['nonce'], true);
	$kdfOps  = (int) $meta['kdf_ops'];
	$kdfMem  = (int) $meta['kdf_mem'];

	if ($salt === false || strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
		$failReason = 'salt length invalid';
		return null;
	}
	if ($nonce === false || strlen($nonce) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES) {
		$failReason = 'nonce length invalid';
		return null;
	}
	if ($kdfOps < 1 || $kdfOps > KDF_OPS_MAX || $kdfMem < 8192 || $kdfMem > KDF_MEM_MAX) {
		$failReason = 'KDF parameters out of accepted bounds (possible tampering)';
		return null;
	}

	$key = sodium_crypto_pwhash(
		SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES,
		$passphrase, $salt, $kdfOps, $kdfMem
	);

	// AEAD: $metaJson is additional data. Returns false on auth failure.
	$plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($cipher, $metaJson, $nonce, $key);

	sodium_memzero($key);
	sodium_memzero($salt);

	if ($plain === false) {
		$failReason = 'wrong passphrase or tampered payload';
		return null;
	}
	return $plain;
}

// --- Main -------------------------------------------------------------------

if (!extension_loaded('sodium')) {
	fwrite(STDERR, "FATAL: ext-sodium is required but not loaded.\n");
	exit(1);
}

$selfUrl = $_SERVER['REQUEST_URI'] ?? '';

if (PHP_SAPI !== 'cli') {
	$passphrase = obtain_passphrase($selfUrl);
	header('Content-Type: text/plain; charset=utf-8');
} else {
	$passphrase = obtain_passphrase($selfUrl);
}

echo "=== DPAPI Passphrase Vault PoC DPAPI: READ ===\n";

[$idName, $idSid] = windows_identity();
echo 'PHP SAPI            : ' . PHP_SAPI . "\n";
echo 'get_current_user()  : ' . get_current_user() . "\n";
echo 'Windows identity    : ' . $idName . "\n";
echo 'Windows SID         : ' . $idSid . "\n";
echo 'DPAPI scope         : ' . DPAPI_SCOPE . "\n";
print_extra_allowed_sids();
echo 'ProgramData         : ' . (getenv('ProgramData') ?: 'C:\\ProgramData') . "\n";

if (($warn = service_account_warning($idSid)) !== null) {
	echo "WARNING: {$warn}\n";
	echo "         DPAPI LocalMachine is machine-bound. On-host decryption of the\n";
	echo "         OUTER layer is unrestricted; the passphrase gates the INNER layer.\n";
}

$target = dpapi_passphrase_vault_poc_path();
echo 'Target file path    : ' . $target . "\n";

$dir = dirname($target);
if (is_dir($dir)) {
	$dirAclOk = print_acl_status($dir, 'directory');
} else {
	$dirAclOk = false;
	echo "ACL status (directory) : WARNING - directory does not exist.\n";
}

$exists = is_file($target);
echo 'File accessible     : ' . ($exists ? 'yes' : 'no') . "\n";
if (!$exists) {
	echo "Decryption success  : NO\nReason: file missing or this identity cannot access it.\n";
	sodium_memzero($passphrase);
	exit(1);
}

$fileAclOk = print_acl_status($target, 'secret file');
if (!$dirAclOk || !$fileAclOk) {
	echo "WARNING: ACL diagnostics report broad access.\n";
}

// --- Outer layer: DPAPI unprotect (reachable by any on-host process) --------
$outerB64 = trim((string) file_get_contents($target));
try {
	$inner = run_dpapi_helper($helperPath, 'unprotect', DPAPI_SCOPE, $outerB64);
	$dpapiOk = true;
} catch (Throwable $e) {
	$inner   = '';
	$dpapiOk = false;
	$dpapiReason = $e->getMessage();
}
echo 'DPAPI unprotect     : ' . ($dpapiOk ? 'yes' : 'NO') . "\n";
if (!$dpapiOk) {
	echo 'Reason              : ' . ($dpapiReason ?? 'unknown') . "\n";
	echo "Hint: same physical machine required; or the file is corrupt.\n";
	sodium_memzero($passphrase);
	exit(1);
}

// --- Inner layer: passphrase-gated AEAD (THE value-add over plain DPAPI) ----
$plain = decrypt_inner_blob($inner, $passphrase, $failReason);
sodium_memzero($passphrase);

$innerOk = $plain !== null;
echo 'Inner AEAD decrypt  : ' . ($innerOk ? 'yes' : 'NO') . "\n";
if (!$innerOk) {
	echo 'Reason              : ' . $failReason . "\n";
	echo "Note: DPAPI unprotect SUCCEEDED but the secret is still locked. That gap\n";
	echo "      is exactly what the passphrase layer buys over plain DPAPI.\n";
	exit(1);
}

if (DEBUG_PRINT_SECRET) {
	echo 'Decrypted secret    : ' . $plain . "  (DEBUG_PRINT_SECRET=true)\n";
} else {
	echo "Decrypted secret    : (hidden; set DEBUG_PRINT_SECRET=true to reveal)\n";
}

$matches = hash_equals(EXPECTED_SECRET, $plain); // constant-time
echo 'Secret matches expected: ' . ($matches ? 'yes' : 'no') . "\n";

sodium_memzero($plain);

exit($matches ? 0 : 1);
