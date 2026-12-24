-- The earlier platform/prefix fragment adds these columns with dynamic SQL.
-- Declare them for sqlc's static catalogue too; PostgreSQL already has both.
ALTER TABLE managed_endpoints
    ADD COLUMN IF NOT EXISTS platform text,
    ADD COLUMN IF NOT EXISTS homebrew_prefix text;

ALTER TABLE managed_endpoints
    ALTER COLUMN platform SET NOT NULL,
    ALTER COLUMN homebrew_prefix SET NOT NULL;
