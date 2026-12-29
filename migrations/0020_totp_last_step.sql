-- Highest TOTP time step already accepted for a user; a code is single-use
-- because a step at or below this value is refused.
ALTER TABLE totp_secrets ADD COLUMN last_used_step bigint NOT NULL DEFAULT 0;
