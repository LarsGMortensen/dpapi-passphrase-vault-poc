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
 * DPAPI Passphrase Vault PoC - WRITE.
 *
 * Two-layer vault model:
 *
 *   plaintext secret
 *     -> Argon2id(passphrase + salt) derives a 32-byte key             (inner)
 *     -> XChaCha20-Poly1305 encrypts the secret                        (inner)
 *     -> public metadata bound as AEAD additional data                 (inner)
 *     -> DPAPI LocalMachine protects the serialized inner blob         (outer)
 *     -> written atomically to a hardened-ACL file under ProgramData
 *
 * Why two layers:
 * - DPAPI LocalMachine (outer): machine-binds the file so a raw copy taken off
 *   this machine is useless, and lets both SYSTEM (HTTP) and Lars (CLI) use the
 *   same vault on this one machine.
 * - Passphrase layer (inner): this is the part that protects against automatic
 *   on-host DPAPI decryption. Any local process can run the outer unprotect, but
 *   without the human passphrase it is left with AEAD ciphertext and no key.
 *
 * This does NOT protect against: Keylogging, scraping the secret out of process
 * memory during an active operation, or a fully compromised machine/process.
 * This is a local single-developer vault, not an enterprise HSM.
 */

// --- PoC configuration ------------------------------------------------------

const EXPECTED_SECRET = 'not-a-real-secret-demo-value'; // PoC test secret only
const SECRET_ID       = 'poc/test-secret';
const DPAPI_SCOPE     = 'LocalMachine';

/*
 * Argon2id cost. MODERATE is the preferred floor for crown-jewel secrets.
 * MODERATE memory is ~256 MiB of libsodium allocation (outside PHP memory_limit,
 * but the box must have the RAM; SENSITIVE ~1 GiB can thrash under concurrent
 * FastCGI requests, so we cap at MODERATE here). INTERACTIVE is only acceptable
 * for fast local iteration, never for real secrets.
 */
const KDF_OPS = SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE;
const KDF_MEM = SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE;

// Sanity bounds used on READ to refuse pathological KDF params from a tampered
// metadata block before we attempt the (expensive) derivation.
const KDF_MEM_MAX = 1073741824; // 1 GiB hard ceiling

// --- ACL constants (hardening preserved from the prior PoC) -----------------

const ACL_SYSTEM_SID         = 'S-1-5-18';
const ACL_ADMINISTRATORS_SID = 'S-1-5-32-544';
const ACL_BUILTIN_USERS_SID  = 'S-1-5-32-545';
const ACL_AUTH_USERS_SID     = 'S-1-5-11';
const ACL_EVERYONE_SID       = 'S-1-1-0';

const ACL_BROAD_SIDS = [
	'BUILTIN\\Users / BUILTIN\\Brugere'       => ACL_BUILTIN_USERS_SID,
	'Authenticated Users / Godkendte brugere' => ACL_AUTH_USERS_SID,
	'Everyone / Alle'                         => ACL_EVERYONE_SID,
];

// Extra operator/service SIDs that should retain access even when another
// identity creates the vault. Keep this narrow; never add broad group SIDs.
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

// --- Environment / process helpers ------------------------------------------

/** Resolve the vault file path under machine-wide ProgramData. */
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
 * Run a small Windows command and capture STDOUT/STDERR.
 *
 * NOTE: the passphrase is NEVER passed here. Child processes inherit this
 * process' environment, so the passphrase must never live in an env var either.
 *
 * @param list<string> $cmd Command and arguments. Arguments must be non-secret.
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

/** @return array{0: string, 1: string} [friendlyName, sid] */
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
		ACL_SYSTEM_SID => 'Running as LocalSystem (SYSTEM).',
		'S-1-5-19'     => 'Running as LocalService.',
		'S-1-5-20'     => 'Running as NetworkService.',
		default        => null,
	};
}

function is_valid_sid(string $sid): bool {
	return (bool) preg_match('/^S-\d-\d+(?:-\d+)+$/', $sid);
}

function icacls_sid_arg(string $sid, string $permission): string {
	return '*' . $sid . ':' . $permission;
}

function is_broad_sid(string $sid): bool {
	return in_array($sid, array_values(ACL_BROAD_SIDS), true);
}

/** @return list<string> */
function allowed_acl_sids(string $currentSid): array {
	$allowedSids = [ACL_SYSTEM_SID, ACL_ADMINISTRATORS_SID];
	foreach (ACL_EXTRA_ALLOWED_SIDS as $sid) {
		if (is_valid_sid($sid) && !is_broad_sid($sid)) {
			$allowedSids[] = $sid;
		}
	}
	if (is_valid_sid($currentSid) && !is_broad_sid($currentSid)) {
		$allowedSids[] = $currentSid;
	}
	return array_values(array_unique($allowedSids));
}

function print_extra_allowed_sids(): void {
	if (ACL_EXTRA_ALLOWED_SIDS === []) {
		echo "Extra allowed SIDs  : (none)\n";
		return;
	}
	echo 'Extra allowed SIDs  : ' . implode(', ', ACL_EXTRA_ALLOWED_SIDS) . "\n";
	foreach (ACL_EXTRA_ALLOWED_SIDS as $sid) {
		if (!is_valid_sid($sid)) {
			echo 'ACL warning (configuration): invalid extra SID ignored: ' . $sid . "\n";
		} elseif (is_broad_sid($sid)) {
			echo 'ACL warning (configuration): broad extra SID ignored: ' . $sid . "\n";
		}
	}
}

/** Disable inheritance, grant the narrow allow-list, strip broad groups. */
function harden_acl(string $path, bool $isDirectory, string $currentSid, string $label): bool {
	if (PHP_OS_FAMILY !== 'Windows') {
		echo 'ACL hardening (' . $label . ") : WARNING - skipped; not on Windows.\n";
		return false;
	}
	if (!is_valid_sid($currentSid)) {
		echo 'ACL hardening (' . $label . ") : WARNING - skipped; current SID unknown.\n";
		return false;
	}

	$allowedSids = allowed_acl_sids($currentSid);
	$permission  = $isDirectory ? '(OI)(CI)(F)' : 'F';

	$grantArgs = ['icacls', $path, '/grant:r'];
	foreach ($allowedSids as $sid) {
		$grantArgs[] = icacls_sid_arg($sid, $permission);
	}

	$removeArgs = ['icacls', $path, '/remove:g'];
	foreach (array_values(ACL_BROAD_SIDS) as $sid) {
		$removeArgs[] = '*' . $sid;
	}

	$steps = [
		'disable inheritance (copy current ACEs)' => ['icacls', $path, '/inheritance:d'],
		'grant allowed principals'                => $grantArgs,
		'remove broad grants'                     => $removeArgs,
	];

	$ok = true;
	foreach ($steps as $step => $cmd) {
		$result = run_process($cmd);
		if ($result['exit'] !== 0) {
			$ok = false;
			$details = trim($result['stderr']) !== '' ? trim($result['stderr']) : trim($result['stdout']);
			echo 'ACL warning (' . $label . '): icacls failed while trying to ' . $step . '. ' . ($details !== '' ? $details : '(no output)') . "\n";
		}
	}

	echo 'ACL hardening (' . $label . ') : ' . ($ok ? 'attempted' : 'WARNING - one or more icacls steps failed') . "\n";
	return $ok;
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

/** Run the DPAPI helper (outer layer). Payload travels on STDIN, never argv. */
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

// --- Inner crypto layer (libsodium) -----------------------------------------

/**
 * Build the public metadata block.
 *
 * Deterministic by construction: fixed key order + JSON_UNESCAPED_SLASHES.
 * The exact bytes returned here are stored verbatim AND used as AEAD additional
 * data, so the read path never reconstructs them (which avoids int/string type
 * drift breaking authentication).
 */
function build_metadata_json(string $secretId, int $kdfOps, int $kdfMem, string $saltB64, string $nonceB64): string {
	$meta = [
		'format'     => 'dpapi-passphrase-vault-poc-secret',
		'version'    => 1,
		'secret_id'  => $secretId,
		'protection' => 'dpapi-localmachine+xchacha20poly1305-argon2id',
		'kdf'        => 'argon2id',
		'kdf_ops'    => $kdfOps,
		'kdf_mem'    => $kdfMem,
		'cipher'     => 'xchacha20poly1305-ietf',
		'salt'       => $saltB64,
		'nonce'      => $nonceB64,
	];
	return json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
}

/**
 * Encrypt plaintext into the serialized inner blob (JSON).
 *
 * The inner blob stores the metadata bytes verbatim (base64) plus the AEAD
 * ciphertext (base64). The XChaCha20-Poly1305 tag covers both ciphertext and
 * the metadata (bound as additional data), so any tampering with salt, nonce,
 * KDF params, secret_id, etc. makes decryption fail.
 */
function build_inner_blob(string $passphrase, string $plaintext): string {
	$salt  = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
	$nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

	$metaJson = build_metadata_json(
		SECRET_ID, KDF_OPS, KDF_MEM, base64_encode($salt), base64_encode($nonce)
	);

	$key = sodium_crypto_pwhash(
		SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES,
		$passphrase, $salt, KDF_OPS, KDF_MEM
	);

	// $metaJson is the additional data (authenticated, not encrypted).
	$cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $metaJson, $nonce, $key);

	sodium_memzero($key);
	sodium_memzero($salt);
	sodium_memzero($nonce);

	return json_encode([
		'meta_b64' => base64_encode($metaJson),
		'ct_b64'   => base64_encode($cipher),
	], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
}

// --- Passphrase acquisition -------------------------------------------------

/**
 * Obtain the DPAPI Passphrase Vault PoC unlock phrase.
 *
 * CLI : read one line from STDIN. NOTE: on a Windows console this echoes; for a
 *       PoC that is acceptable. A real vault implementation must use a non-echoing prompt.
 * HTTP: POST field only. A GET / missing field renders a POST form and exits, so
 *       the phrase never lands in URLs, access logs, or argv. (CSRF protection is
 *       out of scope for this PoC; a real vault implementation must add it.)
 *
 * Never echoed back anywhere.
 */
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

/** Render a minimal POST form (HTTP only) and terminate. */
function http_render_form_and_exit(string $action): never {
	header('Content-Type: text/html; charset=utf-8');
	$safeAction = htmlspecialchars($action, ENT_QUOTES, 'UTF-8');
	echo "<!doctype html><meta charset=utf-8><title>DPAPI Passphrase Vault PoC</title>";
	echo "<h1>DPAPI Passphrase Vault PoC DPAPI</h1>";
	echo "<form method=post action=\"{$safeAction}\" autocomplete=off>";
	echo "<p>DPAPI Passphrase Vault PoC unlock phrase: <input type=password name=passphrase autocomplete=off autofocus></p>";
	echo "<p><button type=submit>Submit</button></p></form>";
	exit(0);
}

// --- Main -------------------------------------------------------------------

if (!extension_loaded('sodium')) {
	fwrite(STDERR, "FATAL: ext-sodium is required but not loaded.\n");
	exit(1);
}

$selfUrl = $_SERVER['REQUEST_URI'] ?? '';

if (PHP_SAPI !== 'cli') {
	// Acquire the phrase BEFORE switching the response to text/plain, because the
	// form branch needs text/html.
	$passphrase = obtain_passphrase($selfUrl);
	header('Content-Type: text/plain; charset=utf-8');
} else {
	$passphrase = obtain_passphrase($selfUrl);
}

echo "=== DPAPI Passphrase Vault PoC DPAPI: WRITE ===\n";

[$idName, $idSid] = windows_identity();
echo 'PHP SAPI            : ' . PHP_SAPI . "\n";
echo 'get_current_user()  : ' . get_current_user() . "\n";
echo 'Windows identity    : ' . $idName . "\n";
echo 'Windows SID         : ' . $idSid . "\n";
echo 'DPAPI scope         : ' . DPAPI_SCOPE . "\n";
echo 'KDF                 : argon2id ops=' . KDF_OPS . ' mem=' . KDF_MEM . " (MODERATE)\n";
print_extra_allowed_sids();
echo 'ProgramData         : ' . (getenv('ProgramData') ?: 'C:\\ProgramData') . "\n";

if (($warn = service_account_warning($idSid)) !== null) {
	echo "WARNING: {$warn}\n";
	echo "         DPAPI LocalMachine is machine-bound, not user-bound. On-host\n";
	echo "         decryption is gated only by the passphrase layer below.\n";
}

$target = dpapi_passphrase_vault_poc_path();
echo 'Target file path    : ' . $target . "\n";

$dir = dirname($target);
if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
	echo "Write success       : NO\nReason: could not create directory {$dir}\n";
	exit(1);
}

harden_acl($dir, true, $idSid, 'directory after mkdir');

// Build inner (passphrase) layer, then outer (DPAPI) layer.
$plaintext = EXPECTED_SECRET;
try {
	$inner = build_inner_blob($passphrase, $plaintext);
} catch (Throwable $e) {
	sodium_memzero($passphrase);
	echo "Write success       : NO\nReason: inner encryption failed: " . $e->getMessage() . "\n";
	exit(1);
}
sodium_memzero($passphrase);
sodium_memzero($plaintext);

try {
	$outerB64 = trim(run_dpapi_helper($helperPath, 'protect', DPAPI_SCOPE, $inner));
} catch (Throwable $e) {
	echo "Write success       : NO\nReason: " . $e->getMessage() . "\n";
	exit(1);
}
if ($outerB64 === '') {
	echo "Write success       : NO\nReason: helper returned empty output.\n";
	exit(1);
}

// Atomic write: temp file + rename.
$tmp = $target . '.tmp';
if (file_put_contents($tmp, $outerB64, LOCK_EX) === false) {
	echo "Write success       : NO\nReason: could not write temp file.\n";
	exit(1);
}
if (!@rename($tmp, $target)) {
	@unlink($target);
	if (!@rename($tmp, $target)) {
		@unlink($tmp);
		echo "Write success       : NO\nReason: atomic rename failed.\n";
		exit(1);
	}
}

harden_acl($dir, true, $idSid, 'directory after write');
harden_acl($target, false, $idSid, 'secret file after write');
$dirAclOk  = print_acl_status($dir, 'directory after write');
$fileAclOk = print_acl_status($target, 'secret file after write');

// Plaintext-absent check. NOTE: with the inner AEAD layer this is now vacuous
// (the secret is encrypted twice before hitting disk); kept only as a cheap
// regression tripwire, NOT as evidence the passphrase layer works.
$raw         = (string) file_get_contents($target);
$plainAbsent = !str_contains($raw, EXPECTED_SECRET);
$decoded     = base64_decode($raw, true);
if ($decoded !== false) {
	$plainAbsent = $plainAbsent && !str_contains($decoded, EXPECTED_SECRET);
}

if (!$dirAclOk || !$fileAclOk) {
	echo "WARNING: ACL diagnostics still report broad access; do not trust the\n";
	echo "         vault as local-user-isolated until icacls is clean.\n";
}

echo 'Bytes written       : ' . strlen($raw) . "\n";
echo 'Plaintext absent    : ' . ($plainAbsent ? 'yes' : 'NO') . " (vacuous with AEAD; tripwire only)\n";
echo 'Write success       : ' . ($plainAbsent ? 'yes' : 'NO (plaintext leaked!)') . "\n";

exit($plainAbsent ? 0 : 1);
