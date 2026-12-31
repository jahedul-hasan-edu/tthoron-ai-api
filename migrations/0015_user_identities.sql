-- +goose Up
-- The Google and Facebook accounts that sign in to a user. subject is the provider's permanent ID for the person;
-- never match on the email, which can change hands.
CREATE TABLE app.user_identities (
  provider    text NOT NULL CHECK (provider IN ('google', 'facebook')),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  user_id     uuid NOT NULL REFERENCES app.users(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, subject)
);
CREATE INDEX user_identities_user_idx ON app.user_identities (user_id);

-- Same Supabase hardening as 0003.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON app.user_identities FROM anon, authenticated';
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE app.user_identities ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE app.user_identities;
