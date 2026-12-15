# Minimal database example

The [minimal Express example](../minimal-express/README.md), keeping sessions in
Redis or Postgres. Sessions then survive a restart and are shared between
servers. The code is in [server.js](server.js).

From the project root:

```bash
npm install
```

With Redis:

```bash
npm install --no-save redis
```

```bash
REDIS_URL=redis://localhost:6379 npm run start:minimal-database
```

Or with Postgres, which creates its tables on first start:

```bash
npm install --no-save pg
```

```bash
DATABASE_URL=postgres://user:password@localhost:5432/dbname npm run start:minimal-database
```

Open <http://localhost:3000>.

In your own app:

- Listen for `error` on the client or pool, or a dropped connection ends the
  process.
- Call `kestrel.sweep()` from time to time. Postgres needs it to remove old
  entries.
- The rate limit is still counted in each server process.
