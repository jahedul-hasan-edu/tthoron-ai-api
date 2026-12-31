# tthoron API

## Prerequisites

- Go 1.27+
- PostgreSQL 14+ (local, Docker or Supabase)

## Setup

```powershell
Copy-Item .env.example .env
go run ./cmd/keygen
```

In `.env`, paste the printed keys into `APP_CONFIG` and set `db.dsn` to your database. On Supabase, use the **Session pooler** address.

For a local database in Docker, keep the default `db.dsn` and run `docker compose -f docker-compose.dev.yml up -d postgres`.

Then create the tables and the starting data:

```powershell
go run ./cmd/migrate create
go run ./cmd/migrate seed
```

## Run

```powershell
go run ./cmd/api
```

Everything runs on http://localhost:1000:

| Used by | Path | Docs |
|---|---|---|
| Web and others | `/v1/...` | [/docs](http://localhost:1000/docs) |
| Mobile app | `/mobile/v1/...` | the same as `/v1` |
| Admin console | `/admin/v1/...` | [/admin/docs](http://localhost:1000/admin/docs) |

## Migrate

| Command | What it does |
|---|---|
| `go run ./cmd/migrate up` | Applies new migrations (create, change, delete). Run after each pull. |
| `go run ./cmd/migrate create` | Creates only the missing tables, without data |
| `go run ./cmd/migrate seed` | Adds the starting data, keeps existing rows |
| `go run ./cmd/migrate status` | Lists the migrations |

Tables are in the `app` schema, not `public`.

## More

[Settings and admin console](RUNNING.md) · [Tables](docs/database-tables.md) · [AWS and moving data](deploy/aws/README.md)
