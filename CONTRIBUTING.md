# Contributing

You need Go (the version in `go.mod`), Node 22, PostgreSQL 15 or later, and `pg_dump`.

```sh
npm --prefix web ci && npm --prefix web run build
export KEYPHOENIX_TEST_DATABASE_URL='postgres://user:password@localhost:5432/postgres?sslmode=disable'
go vet ./... && go test ./...
```

The database user must be allowed to create databases and roles. Each test makes its own database and drops it. Without the variable, database tests are skipped.

Keyphoenix is two processes: `keyphoenix serve` and `keyphoenix worker`. For work on the web pages, run both, with the server on port 8080, and `npm --prefix web run dev` beside them.

## Rules that tests enforce

- Every table with an organization's data calls `isolate_tenants` in its migration.
- Every API route has an access rule and an entry in `openapi.yaml`.
- Every connector passes `connectortest.Run` and declares every capability.
- Outgoing requests use a client from `internal/netguard`. Creating any other client or connection fails `TestNoOtherClient`.
- Whatever needs a connection's private key belongs in the worker. The web server refuses to start with the worker key.
- Migrations are never edited after a release. Add a new one.
- The server serves with a database login that owns nothing. Anything that needs the owner belongs in `keyphoenix migrate`.

After changing dependencies, run `scripts/notices.sh`. It stops at a license that does not suit Apache-2.0.
