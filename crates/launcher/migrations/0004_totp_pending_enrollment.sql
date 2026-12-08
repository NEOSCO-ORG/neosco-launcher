-- Two-step TOTP enrollment: a new secret stays pending until the operator proves possession of it
-- with a valid code. Only then is it promoted to the active secret and 2FA becomes enabled.
ALTER TABLE admin_auth ADD COLUMN totp_pending_secret_encrypted TEXT;
ALTER TABLE admin_auth ADD COLUMN totp_pending_recovery_json TEXT;
