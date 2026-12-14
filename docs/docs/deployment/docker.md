---
icon: lucide/container
---

# Docker Deployment

The default OpenSOAR deployment is Docker Compose based.

## PostgreSQL-only image

Build the default image for an existing PostgreSQL database:

```bash
docker build -t opensoar .
docker run --name opensoar -p 8000:8000 \
  -e DATABASE_URL -e JWT_SECRET -e API_KEY_SECRET opensoar
```

Set `DATABASE_URL` to a `postgresql+asyncpg://` URL and export it alongside
`JWT_SECRET` and `API_KEY_SECRET`. The image serves the UI and API on port 8000
and starts the workers. To split them, run the same image with
`python -m opensoar.runner api` and `python -m opensoar.runner worker`, or use
`docker compose -f docker-compose.postgres.yml up -d --build`.

Startup runs Alembic and installs the queue schema. Use a database role with
schema creation privileges and a direct connection or session pooling. For
Kubernetes, give the image the same environment variables and expose port 8000.
The existing `/api/v1/health` endpoint reports database status in its response
body. A 30-second termination grace period gives the API and workers time to drain.

To switch an existing deployment, stop job producers, drain Redis with the
Celery workers still running, then stop those workers and start the new image
against the same database. Enable `RETENTION_SCHEDULE_ENABLED=true` only if you
want the PostgreSQL worker to run the daily retention purge.

The image includes [AI incident triage](incident-triage.md), its default
profiles under `/app/examples/triage`, and the agent dependencies. Set
`--build-arg INSTALL_TRIAGE=0` to build without the agent dependencies. Set
`TRIAGE_AGENT_DIR` and mount the same path in both services when using custom
profiles. Compose reads its project `.env` for interpolation.

When building with rootless Podman, give the build access to the host network
so the UI dependency install can resolve npm's registry:

```bash
podman build --network=host --target deploy -t opensoar .
```

## Services

The standard setup includes:

- `api`
- `worker`
- `postgres`
- `redis`
- `ui`
- `migrate` for schema upgrades during setup flows

## Relevant Environment Variables

```text
DATABASE_URL=postgresql+asyncpg://...
REDIS_URL=redis://...
CELERY_BROKER_URL=redis://...
PLAYBOOK_DIRS=/app/playbooks
JWT_SECRET=...
API_KEY_SECRET=...
```

Notes:

- `REDIS_URL` is used as the default Celery result backend.
- `CELERY_BROKER_URL` can be set separately when you want the worker queue transport on a different Redis DB or instance.

## Volume Mounts

For local development, the default Compose setup mounts:

- `./src` into the API and worker containers
- `./playbooks` into `/app/playbooks`

That mount is what makes local playbook iteration possible.

## Operational Notes

- restarting `api` refreshes in-process playbook discovery
- restarting `worker` ensures execution uses the latest playbook code
- `migrate` is for Alembic schema migrations only
- in the default root `docker-compose.yml`, `api` and `worker` both wait for `migrate` to complete successfully before they start
- `JWT_SECRET` and `API_KEY_SECRET` must both be set to non-empty values or startup will fail fast

## Production Advice

Treat playbooks like application code:

- version them in Git
- review them in pull requests
- deploy them alongside the services that execute them
- restart the relevant services in a controlled way

If you want a future “upload playbook” experience, that should be designed as an explicit product feature rather than inferred from the current Docker model.

## Upgrade Procedure

For the packaged self-hosted path:

```bash
docker compose -f deploy/docker-compose.yml pull
docker compose -f deploy/docker-compose.yml up -d
```

That keeps the `migrate`, `api`, `worker`, and `ui` images aligned during the upgrade.

For the root repository Compose path used by most local and single-host operators:

```bash
docker compose up -d --build
```

That path rebuilds the local `migrate`, `api`, `worker`, and `ui` images from the current checkout so schema and runtime changes move together.

## Post-Upgrade Validation

After an upgrade:

1. Confirm the API health endpoint returns `status: ok`.
2. Check `docker compose ps` and confirm `api`, `worker`, `postgres`, and `redis` are up.
3. Review `docker compose logs migrate api worker --tail 100`.
4. Confirm API startup logs still show expected playbook discovery.
5. Send a low-risk webhook test and confirm the worker still executes queued automation.

## Backup and Rollback Guidance

- Back up Postgres before upgrades that may apply new Alembic revisions.
- Do not assume image rollback alone is safe after migrations have already run.
- If rollback is required after a migration, restore the database and keep `migrate`, `api`, and `worker` on the same application/plugin image set.
