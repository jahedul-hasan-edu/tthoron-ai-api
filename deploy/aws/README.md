# AWS Lambda deployment

| File | What it is |
|---|---|
| `bootstrap.yaml` | One-time stack: the private bucket for packaged code, and the roles that GitHub Actions releases with |
| `template.yaml` | The app stack (AWS SAM): public API, admin API, jobs every minute, migrations, gradual rollout |
| `build.py` | Builds the Lambda packages into `bin/lambda/` |
| `release.sh` | Uploads the packages, migrates the database, updates the app stack |
| `put_config.py` | Copies `APP_CONFIG` from `.env` into an encrypted Parameter Store parameter |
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

`AppEnv=dev` returns sign-in codes in responses. The template refuses to combine it with an API that is open to
everyone: `ApiAllowedCidrs` must then list your own networks.
