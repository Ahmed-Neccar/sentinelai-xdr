# RC2 sensor credential file migration

The sensor now refuses to consume files whose confidentiality it cannot verify. Existing insecure signing keys are not overwritten or silently replaced. Do not copy production credential values, private keys, or logs containing them into bug reports.

## Windows

- A downloaded enrollment JSON is initially plaintext. Store it in a private location. The sensor requires that the file belongs to the current sensor identity (or trusted local system/administrator owner); it replaces and verifies the DACL on the same open file handle before reading. Only the current identity and SYSTEM receive access. Failure to apply/verify protection, a reparse point, multiple hard links, or an untrusted owner prevents reading.
- Existing signing-key files from RC1 may have inherited or excessive access. If the sensor refuses an existing key, an authorized administrator should inspect the file's owner and permissions and restore the required protected, non-inherited ACL for the sensor identity and SYSTEM using approved OS administration procedures. Local administrators are part of the trusted OS boundary. Do not delete an existing key without the administrator's explicit re-enrollment decision; it represents the sensor identity and may already be bound to the server.
- If earlier exposure cannot be ruled out, treat the material as potentially compromised and use authorized credential rotation and re-enrollment rather than merely fixing permissions. This change does not revoke previously exposed credentials or secure files outside the paths it reads.

## Linux / macOS

- The credentials and signing key must be regular, non-symlink, singly linked files owned by the effective service user, with no group/other mode bits. Mode `0600` is recommended. Use a protected state directory; the service must be able to persist its identity there.
- For container bind mounts and system services, verify that the host and container UID mappings match the effective sensor user. Read-only mounts are supported if ownership and mode are already correct. A copied enrollment file with broad permissions is refused, not automatically changed; prepare the file correctly before starting the sensor.
- New signing keys are created in a private exclusive temporary file, synced, and published without overwriting a concurrent or existing key. Failure to protect, write, or load the key prevents starting with a different identity.

## Validation boundary

Windows ACL creation, protection and read refusal are exercised only on synthetic temporary test files. POSIX permission/symlink tests run on POSIX CI (not Windows); no real enrollment file, host credential, or sensor state was inspected. No live sensor, real user ACL, server action, or host privilege change is required to run these focused tests.
