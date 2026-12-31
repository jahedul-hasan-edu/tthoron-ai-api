-- +goose Up
-- Lets any API instance serve a generation that runs on another one (AWS Lambda, or several
-- containers): the owner saves its SSE events here in small batches, so a client can reconnect
-- anywhere, and reads cancel_requested_at to stop when another instance received the cancel.
-- lease_until is renewed while the owner is alive; once it lapses the generation is treated as lost.
-- Additive only: the previous release keeps working against this schema.
ALTER TABLE app.generations
  ADD COLUMN lease_until         timestamptz,
  ADD COLUMN cancel_requested_at timestamptz;

CREATE TABLE app.generation_events (
  generation_id uuid NOT NULL REFERENCES app.generations(id) ON DELETE CASCADE,
  seq           int  NOT NULL, -- id of the first SSE event in the batch
  last_seq      int  NOT NULL, -- id of the last one
  events        json NOT NULL, -- [{"id":1,"name":"delta","data":{…}}, …]; json (not jsonb) keeps the exact bytes
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (generation_id, seq)
);
CREATE INDEX generation_events_expires_idx ON app.generation_events (expires_at);

-- Same Supabase hardening as 0003 for the new table.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON app.generation_events FROM anon, authenticated';
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE app.generation_events ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE app.generation_events;
ALTER TABLE app.generations
  DROP COLUMN cancel_requested_at,
  DROP COLUMN lease_until;
