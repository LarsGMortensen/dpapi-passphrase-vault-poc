# DPAPI Passphrase Vault PoC

A small Windows/PHP proof of concept for a local passphrase-gated secrets vault using Windows DPAPI and libsodium.

This project demonstrates a two-layer local secrets model for developer machines:

1. **Inner layer:** A human passphrase is used with Argon2id to derive an encryption key.
2. **Outer layer:** The encrypted blob is protected with Windows DPAPI using the LocalMachine scope.

The goal is to explore a practical pattern for storing local development secrets without committing plaintext credentials to source control.

## Status

This repository is an educational proof of concept.

It is intentionally small, explicit, and inspectable. It is not production-ready vault software, password manager software, credential management infrastructure, or a substitute for a reviewed security product.

## What this PoC demonstrates

The PoC shows how a local secret can be protected by combining:

- PHP 8.3+
- The PHP sodium extension
- Argon2id password hashing / key derivation
- XChaCha20-Poly1305 authenticated encryption
- Windows Data Protection API (DPAPI)
- Local filesystem ACL hardening
- A small PowerShell helper for DPAPI operations

The important design idea is that the stored vault file should not be useful on its own.

An attacker should need both:

- Access to the local machine context capable of unprotecting the DPAPI blob.
- The passphrase needed to decrypt the inner libsodium layer.

## Threat model

This PoC is aimed at local developer-machine scenarios.

It may be useful as inspiration for protecting local development secrets such as API tokens, deployment keys, or private configuration values.

It is not intended to defend against every local compromise scenario.

### Intended protection

This PoC is intended to reduce the risk of accidentally exposing secrets through:

- Git commits.
- Plaintext config files.
- Simple file copying.
- Casual local inspection.
- Backups that include application directories but not the full Windows machine context.

### Not intended protection

This PoC does not claim to protect against:

- Malware running as the same user.
- Malware running as Administrator or LocalSystem.
- A compromised web server process.
- Keyloggers.
- Memory inspection.
- A malicious local administrator.
- A public or shared HTTP deployment.
- Poor passphrases.
- Misconfigured filesystem permissions.

## Important security notes

Do not expose these scripts on a public web server.

Do not use this PoC as-is for production secrets.

Do not commit generated vault files.

Do not commit real tokens, passwords, passphrases, or encrypted production secrets.

Do not treat DPAPI LocalMachine as user-bound isolation.

Do not assume the included ACL logic is sufficient for every Windows environment.

Do not use the browser-based passphrase form in a shared, public, or untrusted HTTP context.

Review filesystem permissions, Windows identity boundaries, backup behavior, logging behavior, recovery procedures, and operational risks before adapting the idea.

## Why DPAPI LocalMachine?

DPAPI LocalMachine binds the protected blob to the Windows machine.

That means the DPAPI-protected outer blob is not intended to be portable to another machine.

This is useful for local developer tooling where the secret should stay bound to a specific Windows installation.

However, LocalMachine scope is not the same as user-bound isolation. Other sufficiently privileged local identities may be able to unprotect the blob, depending on context and permissions.

That is why this PoC also includes an inner passphrase-gated encryption layer.

## Why a passphrase layer?

DPAPI protects the outer blob.

The passphrase protects the inner secret.

The passphrase layer means that unprotecting the DPAPI blob alone is not enough to recover the actual secret.

This provides a useful extra boundary for local development scenarios where several Windows identities, services, or elevated processes may exist on the same machine.

## Requirements

- Windows.
- PHP 8.3 or newer.
- PHP sodium extension enabled.
- PowerShell.
- A local web server or PHP setup capable of running the demo scripts.
- Permission to write to the configured vault path.

## Files

```text
check-for-sodium.php
dpapi-helper.ps1
read-secret.php
write-secret.php
````

### check-for-sodium.php

Checks whether the PHP sodium extension is available in the current PHP runtime.

This is useful because PHP CLI and PHP running through HTTP/FastCGI may use different `php.ini` files.

### dpapi-helper.ps1

Small PowerShell helper used to call Windows DPAPI.

It handles protect and unprotect operations for the outer DPAPI layer.

### write-secret.php

Creates the demo vault file.

It derives an encryption key from a passphrase, encrypts the demo secret with libsodium, and then protects the encrypted payload with DPAPI.

### read-secret.php

Reads the demo vault file.

It unprotects the DPAPI layer, asks for the passphrase, decrypts the inner libsodium payload, and verifies the recovered secret.

## Setup

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/dpapi-passphrase-vault-poc.git
cd dpapi-passphrase-vault-poc
```

Make sure PHP can load sodium:

```bash
php -m | findstr sodium
```

If sodium is not listed, enable it in the relevant `php.ini`:

```ini
extension=sodium
```

Be aware that the PHP runtime used by your web server may use a different `php.ini` than PHP CLI.

Run the sodium check through the same runtime you intend to use for the PoC.

Example:

```text
http://localhost/dpapi-passphrase-vault-poc/check-for-sodium.php
```

## Usage

Open the write script locally:

```text
http://localhost/dpapi-passphrase-vault-poc/write-secret.php
```

Enter a passphrase and write the demo secret.

Then open the read script locally:

```text
http://localhost/dpapi-passphrase-vault-poc/read-secret.php
```

Enter the same passphrase and verify that the secret can be recovered.

## Recommended local-only usage

This PoC is safest when used only on a trusted local development machine.

Recommended constraints:

* Bind your local web server to `localhost`.
* Do not expose the directory through a public virtual host.
* Do not deploy this repository to shared hosting.
* Do not run it on a machine used by untrusted users.
* Do not store real production credentials in the demo without hardening the design first.

## Generated files

The PoC may generate an encrypted DPAPI-protected vault file.

Generated secret files should never be committed.

Recommended `.gitignore` entries:

```gitignore
*.dpapi
*.tmp
secret.*
/var/
/vault/
```

## Design overview

The simplified write flow is:

```text
secret
  -> encrypt with libsodium using passphrase-derived key
  -> protect encrypted payload with Windows DPAPI
  -> write DPAPI blob to disk
  -> harden filesystem permissions
```

The simplified read flow is:

```text
read DPAPI blob from disk
  -> unprotect with Windows DPAPI
  -> derive key from passphrase
  -> decrypt libsodium payload
  -> recover secret
```

## Practical limitations

This PoC deliberately avoids hiding complexity behind abstractions.

That makes the flow easier to inspect, but it also means several production concerns are not solved here.

Before adapting the idea, consider at least:

* Secret rotation.
* Multiple named secrets.
* Recovery after machine reinstall.
* Backup and restore behavior.
* Audit logging.
* Passphrase policy.
* Rate limiting.
* Lockout behavior.
* Non-browser CLI usage.
* Separation between read and write permissions.
* Service account identity boundaries.
* Secure deletion expectations.
* Deployment model.
* Test coverage.
* Error handling hardening.

## Production hardening ideas

If turning this idea into a real local developer vault, consider:

* Moving the write/read interface to CLI instead of browser-based HTTP.
* Supporting named secret entries.
* Keeping vault files outside the public web root.
* Enforcing strict file permissions.
* Adding structured metadata with versioning.
* Adding migration support for future vault formats.
* Adding secret rotation workflows.
* Adding explicit backup and recovery documentation.
* Adding automated tests for corrupt blobs and wrong passphrases.
* Adding a clear distinction between machine-bound and user-bound modes.
* Using DPAPI CurrentUser where user-bound isolation is desired.
* Avoiding debug output that can print real secrets.
* Keeping all generated files out of Git by default.

## License

This project is licensed under the MIT License.

See `LICENSE` for the full license text.

## Notice

See `NOTICE` for additional project notes and security disclaimers.

## Disclaimer

This project is provided as-is, without warranty of any kind.

You are responsible for reviewing, testing, adapting, and hardening any derived implementation before using it with real secrets.