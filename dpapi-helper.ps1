<#
DPAPI Passphrase Vault PoC

Copyright (c) 2026-present Lars Grove Mortensen

Licensed under the MIT License.
See LICENSE for the full license text.

This file is part of an educational proof of concept. It is not production
vault software and must not be exposed on a public web server.


.SYNOPSIS
    DPAPI protect/unprotect helper for the DPAPI Passphrase Vault PoC.

.DESCRIPTION
    Wraps Windows DPAPI via the managed
    System.Security.Cryptography.ProtectedData API. Payload bytes are passed over
    STDIN/STDOUT only - never as command-line arguments - so nothing sensitive
    ever appears in the Windows process table.

        Mode 'protect':   STDIN = raw bytes        -> STDOUT = base64(ciphertext)
        Mode 'unprotect': STDIN = base64(ciphertext)-> STDOUT = raw bytes

    This helper is intentionally dumb: it only does the OUTER machine-binding
    layer. The INNER passphrase layer (Argon2id + XChaCha20-Poly1305) lives in
    PHP via libsodium, kept close to the vault logic. This helper never sees the
    passphrase and never sees the plaintext secret - by the time PHP protects
    bytes here, they are already AEAD-encrypted.

    Threat model for THIS layer (LocalMachine scope):
      Protects against: raw vault file copied off this machine (cannot be
      DPAPI-unprotected elsewhere), and broad backup/repo/DB-dump leaks of the
      file. Enables both the SYSTEM HTTP runtime and the Lars CLI runtime to
      unprotect on this one machine.
      Does NOT protect against: any local process that can read the file - it can
      ask Windows to unprotect exactly like we do here. That residual exposure is
      precisely what the PHP passphrase layer is meant to cover.

    Run with Windows PowerShell 5.1 (powershell.exe). ProtectedData is built into
    the System.Security assembly there. Do NOT use pwsh (PS7) unless the
    System.Security.Cryptography.ProtectedData package is present.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('protect', 'unprotect')]
    [string]$Mode,

    [Parameter(Mandatory = $false)]
    [ValidateSet('CurrentUser', 'LocalMachine')]
    [string]$Scope = 'LocalMachine'
)

$ErrorActionPreference = 'Stop'

try {
    Add-Type -AssemblyName System.Security

    $dpScope = if ($Scope -eq 'LocalMachine') {
        [System.Security.Cryptography.DataProtectionScope]::LocalMachine
    } else {
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    }

    # Read ALL bytes from STDIN as raw binary. Reading bytes (not text) avoids any
    # console code-page / encoding mangling of the payload.
    $stdIn  = [Console]::OpenStandardInput()
    $buffer = New-Object System.IO.MemoryStream
    $stdIn.CopyTo($buffer)
    $inputBytes = $buffer.ToArray()
    $buffer.Dispose()

    if ($Mode -eq 'protect') {
        # optionalEntropy = $null on purpose. Any extra entropy would itself be a
        # secret we'd have to store somewhere on this machine - and SYSTEM must be
        # able to unprotect, so shared entropy is not a boundary here anyway.
        $cipher = [System.Security.Cryptography.ProtectedData]::Protect(
            $inputBytes, $null, $dpScope)

        # Emit base64 as ASCII text, no trailing newline. PHP trims anyway.
        [Console]::Out.Write([Convert]::ToBase64String($cipher))
        [Console]::Out.Flush()
    }
    else {
        $b64    = [System.Text.Encoding]::ASCII.GetString($inputBytes).Trim()
        $cipher = [Convert]::FromBase64String($b64)
        $plain  = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $cipher, $null, $dpScope)

        # Write raw bytes straight to the binary stdout stream so no text encoding
        # / BOM is injected. These bytes are still the AEAD-encrypted inner blob;
        # this helper never holds the real plaintext secret.
        $stdOut = [Console]::OpenStandardOutput()
        $stdOut.Write($plain, 0, $plain.Length)
        $stdOut.Flush()
    }

    exit 0
}
catch {
    # Diagnostics go to STDERR; STDOUT stays clean for the payload.
    [Console]::Error.Write($_.Exception.Message)
    exit 1
}