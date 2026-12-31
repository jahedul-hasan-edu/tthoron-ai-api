-- +goose Up
-- WhatsApp sign-in used to save the phone number in users.email. Move it to phone_e164.
-- The pattern is the exact form auth.normalize stores, so a real address such as +880…@example.com
-- never matches.
UPDATE app.users u SET phone_e164 = u.email::text, email = NULL, updated_at = now()
WHERE u.phone_e164 IS NULL AND u.email::text ~ '^\+8801[3-9][0-9]{8}$'
  AND NOT EXISTS (SELECT 1 FROM app.users o WHERE o.phone_e164 = u.email::text);

-- When another account already has the number, both accounts may hold credits and chats, so neither is
-- changed. Each pair is written to the Postgres log (cmd/migrate does not print it). To list them:
--   SELECT u.id AS whatsapp_user, o.id AS phone_user FROM app.users u
--   JOIN app.users o ON o.phone_e164 = u.email::text WHERE u.phone_e164 IS NULL;
-- +goose StatementBegin
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT u.id AS whatsapp_user, o.id AS phone_user FROM app.users u
           JOIN app.users o ON o.phone_e164 = u.email::text WHERE u.phone_e164 IS NULL LOOP
    RAISE WARNING 'user % signed up by WhatsApp with the number of user %: not repaired, resolve by hand', r.whatsapp_user, r.phone_user;
  END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Nothing to undo: the rows were wrong before.
