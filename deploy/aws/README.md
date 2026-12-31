# AWS Lambda deployment

| File | What it is |
|---|---|
| `bootstrap.yaml` | One-time stack: the private bucket for packaged code, and the roles that GitHub Actions releases with |
| `template.yaml` | The app stack (AWS SAM): public API, admin API, jobs every minute, migrations, gradual rollout |
| `build.py` | Builds the Lambda packages into `bin/lambda/` |
| `release.sh` | Uploads the packages, migrates the database, updates the app stack |
| `put_config.py` | Copies `APP_CONFIG` from `.env` into an encrypted Parameter Store parameter |
| `migrate_db.py` | Migrates the database in `.env`: creates or updates the tables, and can bring the data from the old database |
| `../../.github/workflows/release.yml` | Tests every pull request; on `main` it then runs `build.py` and `release.sh` |

How it runs is described in [RUNNING.md](../../RUNNING.md#more-than-one-instance-and-aws-lambda). Requests go through
API Gateway (REST, response streaming) to the unchanged Go server, behind the Lambda Web Adapter layer.

## What a merge to `main` does

1. Runs `go vet` and every test, with a database. A failure stops here.
2. Builds the three packages and uploads them.
3. Migrates the database, while the old version still serves. So **a migration may only add to the schema**: remove
   or rename a column one release after the last code that uses it.
4. Updates the stack. For the public API, a smoke test calls the new version (`/readyz`, `/v1/models`) before it gets
   any traffic. Then it gets 10% of the requests for 5 minutes, then all of them. Replies that are already streaming
   finish on the old version. The admin API and the jobs switch at once.
5. Runs every job once.

If the smoke test fails, or `ApiCrashes` or `ApiServerErrors` goes off during the 5 minutes, traffic returns to the
old version, the whole stack goes back to its previous state, and the run fails. The migration stays, which is safe
because it only added.

Releases run one at a time. A commit that doesn't change a program gives the same package, so that function is left
alone.

## By hand

- **First deployment:** deploy `bootstrap.yaml`, run `put_config.py`, run `build.py` and upload the packages, then
  create the app stack from `template.yaml` with `JobsSchedule=DISABLED`. Invoke the migrate function with
  `{"command": "up"}` and the jobs function with `{"all": true}`, then set `JobsSchedule=ENABLED`.
- **Changed setting:** run `put_config.py` again. A function reads its settings when it starts, so they take full
  effect with the next release that changes the code.
- **Changed stack parameter** (allowed networks, schedule): update the stack. The pipeline keeps the values it finds.
- **Undo a release:** revert the commit on `main`.

## Migrate to a new database

Run these from the repository root. The AWS steps need a sign-in: `aws login --profile tthoron`.

1. In the Supabase dashboard, open the new project and check that it is active. Under **Connect**, copy the
   **Session pooler** address (port 5432). The direct address (`db.<project>.supabase.co`) doesn't work from AWS.
2. In `.env`, set it as `db.dsn` in `APP_CONFIG`. If `db.migrator_dsn` is set, change it too or remove it. Leave
   `providers.keys_key` and `admin.totp_key` as they are, or copied provider keys and admin sign-ins stop working.
3. Test the connection. This changes nothing:

   ```powershell
   python deploy/aws/migrate_db.py --check
   ```

4. Migrate, in **one** of two ways.

   New tables, without the old data:

   ```powershell
   python deploy/aws/migrate_db.py
   ```

   Or with all the data of the old database. Stop using the app first, since rows written meanwhile are missed. The
   number is the version of the stored settings that still names the old database:

   ```powershell
   python deploy/aws/migrate_db.py --from-aws /tthoron/dev/app-config:1
   ```

5. Point AWS to the new database:

   ```powershell
   python deploy/aws/put_config.py /tthoron/dev/app-config
   ```

   Functions that are already running keep the old settings until they restart, at the latest with the next release
   that changes the code.

The old database is never changed. To go back to it, put its address in `.env` again and repeat step 5.

To list the versions of the stored settings, without their contents:

```powershell
aws ssm get-parameter-history --name /tthoron/dev/app-config --query "Parameters[].[Version,LastModifiedDate]" --output text --profile tthoron --region ap-southeast-2
```

After the first setup, a merge to `main` applies new migrations by itself. Run `migrate_db.py` without options only for
a new database, or to apply them by hand.

`AppEnv=dev` returns sign-in codes in responses. The template refuses to combine it with an API that is open to
everyone: `ApiAllowedCidrs` must then list your own networks.
