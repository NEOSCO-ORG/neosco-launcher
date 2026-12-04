# Database backups

Backups are explicit. The launcher never restores a database automatically.
Before a restore it verifies the backup's SHA-256 sidecar, then stops the running
process components, restores the database, and starts them again.

## Optional encryption

The Backups panel has an **encrypt backups** option.

When it is enabled:

- the operator enters a backup password;
- the password is never stored;
- the launcher stores only a random salt and a password-derived key check;
- the derived key is held in memory for the current launcher process only;
- backups are written as chunked AES-256-GCM files (`*.enc`).

After a launcher restart the key is gone. Scheduled encrypted backups stay
paused until an operator unlocks the backup key again. Plain backups do not need
this.

Restore always requires the password for an encrypted backup. The password is
not read from the launcher master key and cannot be recovered from the server.
If the password is lost, the encrypted backups are unrecoverable.

## Integrity

Every backup gets a `*.sha256` sidecar. Restore verifies it before stopping any
component. A modified or truncated file is rejected and the live database is not
touched. AES-GCM also authenticates every encrypted chunk.

## Files

Encrypted backups use this shape:

```text
NEOSCOBK1 | salt | nonce-prefix | chunk-size | chunk[0] | chunk[1] | ...
```

Each chunk is authenticated with its counter as associated data, so chunks
cannot be silently reordered or removed.

## Operational rule

Store the backup password in a separate secret manager or offline vault. A
backup you cannot decrypt is not a backup.
