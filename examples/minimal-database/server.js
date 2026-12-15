// kestrel-session keeping its sessions in Redis or Postgres, so that they survive
// a restart and are shared between servers.
//   npm install && npm install --no-save redis        (or pg)
//   REDIS_URL=redis://localhost:6379 npm run start:minimal-database
//   DATABASE_URL=postgres://user:password@localhost:5432/dbname npm run start:minimal-database
// Your app installs express, kestrel-session and the one database client it uses.
import express from 'express';
import { fileURLToPath } from 'node:url';
import { createKestrel, PostgresStore, RedisStore } from '../../src/index.js';

const file = (name) => fileURLToPath(new URL(name, import.meta.url));

/** Connect, and give back the store with a way to close it. */
export async function connect({ redisUrl, databaseUrl, prefix }) {
  if (!redisUrl === !databaseUrl) throw new Error('set one of REDIS_URL or DATABASE_URL');

  if (redisUrl) {
    const { createClient } = await import('redis');
    const client = createClient({ url: redisUrl });
    client.on('error', (e) => console.error('redis:', e.message)); // without this, a dropped connection ends the process
    await client.connect();
    return { store: new RedisStore(client, { ...(prefix && { prefix: `${prefix}:` }) }), close: () => client.close() };
  }

  const { default: pg } = await import('pg');
  const pool = new pg.Pool({ connectionString: databaseUrl });
  pool.on('error', (e) => console.error('postgres:', e.message));
  const store = new PostgresStore(pool, { ...(prefix && { prefix: `${prefix}_` }) });
  await store.init(); // creates the tables if they are missing
  return { store, close: () => pool.end() };
}

export function createApp(store) {
  const kestrel = createKestrel({ store });
  const app = express();
  app.use('/kestrel', kestrel.router);
  app.use(express.static(file('../../public')));
  app.post('/login', kestrel.rateLimit, express.json(), async (req, res, next) => {
    // Replace this with your own login check. This one accepts any name.
    const user = String(req.body?.username ?? '').trim();
    if (!user) return res.status(400).json({ error: 'username required' });
    try {
      await kestrel.startSession(req, res, user);
      res.json({ ok: true });
    } catch (e) {
      next(e);
    }
  });
  app.get('/api/me', kestrel.requireSession, (req, res) => res.json({ user: req.boundSession.userId }));
  app.get('/', (req, res) => res.sendFile(file('../minimal-express/index.html')));
  return { app, kestrel };
}

if (process.argv[1] === file('server.js')) {
  const { store } = await connect({ redisUrl: process.env.REDIS_URL, databaseUrl: process.env.DATABASE_URL });
  const { app, kestrel } = createApp(store);
  const port = process.env.PORT ?? 3000;
  app.listen(port, 'localhost', () => console.log(`Open http://localhost:${port}`));
  // Redis expires old entries itself; Postgres needs this.
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
