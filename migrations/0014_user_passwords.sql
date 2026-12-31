-- +goose Up
-- Passwords, for accounts that have one. Signing in with a code keeps working without a row here.
-- A table of its own, so that no query on app.users can return a hash by accident.
CREATE TABLE app.user_passwords (
  user_id     uuid PRIMARY KEY REFERENCES app.users(id) ON DELETE CASCADE,
  hash        text NOT NULL CHECK (hash LIKE '$argon2id$%'),
  changed_at  timestamptz NOT NULL DEFAULT now()
);

-- Same Supabase hardening as 0003.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON app.user_passwords FROM anon, authenticated';
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE app.user_passwords ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE app.user_passwords;
