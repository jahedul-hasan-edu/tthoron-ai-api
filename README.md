# tthoron API

## Prerequisites

- Go 1.27+
- PostgreSQL 14+, or Docker to run it locally
- To migrate to another database: Python 3 and the PostgreSQL client tools (`psql`, `pg_dump`). To use the settings stored on AWS, also the AWS CLI.

## Setup and run

1. Start a local database (port 5433), or use your own:

   ```powershell
   docker compose -f docker-compose.dev.yml up -d postgres
   ```

2. Create `.env` and generate the secrets:

   ```powershell
   Copy-Item .env.example .env
   go run ./cmd/keygen
   ```

   Paste the printed values into `APP_CONFIG` in `.env`, and set `db.dsn` to your database. All fields: [RUNNING.md](RUNNING.md#app_config-fields).

3. Create the tables, then start the API:

   ```powershell
   go run ./cmd/migrate up
   go run ./cmd/api
   ```

The API runs on `http://localhost:1000` and the admin API on `http://localhost:9090`.

## Migrate

After pulling changes, update the tables:

```powershell
go run ./cmd/migrate up
```

To move to a new database, set its address as `db.dsn` in `.env` (on Supabase, the **Session pooler** address, port 5432), and update or remove `db.migrator_dsn` if it is set. Then:

```powershell
# test the connection, changes nothing
python deploy/aws/migrate_db.py --check

# create the tables only
python deploy/aws/migrate_db.py

# or create them and copy the data from the old database
python deploy/aws/migrate_db.py --from-env-file .env.old
```

`.env.old` is a copy of the `.env` that names the old database. For AWS, see [deploy/aws/README.md](deploy/aws/README.md#migrate-to-a-new-database).
