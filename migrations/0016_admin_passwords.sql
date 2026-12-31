-- +goose Up
-- Passwords for admins, who sign in with a password and their authenticator.
-- An admin without an authenticator (new, or reset by another admin) has until invited_until to set up their
-- sign-in. The default covers every new admin, and gives those who haven't set up yet a week from now.
ALTER TABLE app.admin_users
  ADD COLUMN password_hash text CHECK (password_hash LIKE '$argon2id$%'),
  ADD COLUMN invited_until timestamptz NOT NULL DEFAULT now() + interval '7 days';

-- +goose Down
ALTER TABLE app.admin_users DROP COLUMN invited_until, DROP COLUMN password_hash;
