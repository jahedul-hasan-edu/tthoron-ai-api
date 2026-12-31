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

All commands use the database in `.env` (`db.migrator_dsn`, or `db.dsn` if that is empty).

| Command | What it does |
|---|---|
| `go run ./cmd/migrate up` | **Migration.** Applies the missing migrations, which may create, change or delete things. Run it after each pull. |
| `go run ./cmd/migrate create` | **Tables only.** Creates the tables that don't exist, without data. Changes nothing that exists. |
| `go run ./cmd/migrate seed` | **Starting data.** Adds the plans, top-up packs, models, prices, prompts and settings the app needs. Existing rows stay as they are. |
| `go run ./cmd/migrate status` | Lists the migrations and whether they ran. |

For a new, empty database, run either `up` (tables and starting data), or `create` and then `seed`.

The tables are in the `app` schema, not `public`. In Supabase's Table Editor, choose `app` in the schema list. What each table is for: [docs/database-tables.md](docs/database-tables.md).

To change the schema, add the next numbered file to `migrations/`, then run `python migrations/baseline/generate.py` (it explains its option) so that `create` and `seed` match.

### Copy the data to another database

Set the new address as `db.dsn` in `.env` (on Supabase, the **Session pooler** address, port 5432), and update or remove `db.migrator_dsn`. The new database must not have the app's tables yet.

```powershell
# test the connection, changes nothing
python deploy/aws/migrate_db.py --check

# create the tables and copy all data from the old database
python deploy/aws/migrate_db.py --from-env-file .env.old
```

`.env.old` is a copy of the `.env` that names the old database. For AWS, see [deploy/aws/README.md](deploy/aws/README.md#migrate-to-a-new-database).
