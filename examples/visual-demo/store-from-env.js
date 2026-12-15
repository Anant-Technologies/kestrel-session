// Pick the demo's session store: REDIS_URL, DATABASE_URL (Postgres), or memory.
// Install the client you need first: `npm install --no-save redis` (or `pg`).
import { PostgresStore, RedisStore } from '../../src/index.js';

export async function storeFromEnv(env = process.env) {
  if (env.REDIS_URL && env.DATABASE_URL) throw new Error('set REDIS_URL or DATABASE_URL, not both');

  if (env.REDIS_URL) {
    const { createClient } = await load('redis');
    const client = createClient({ url: env.REDIS_URL });
    client.on('error', (e) => console.error('redis:', e.message));
    await client.connect();
    return new RedisStore(client);
  }

  if (env.DATABASE_URL) {
    const { default: pg } = await load('pg');
    const pool = new pg.Pool({ connectionString: env.DATABASE_URL });
    pool.on('error', (e) => console.error('postgres:', e.message));
    const store = new PostgresStore(pool);
    await store.init();
    return store;
  }

  return undefined; // the library's in-memory default
}

async function load(name) {
  try {
    return await import(name);
  } catch (e) {
    if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e;
    throw new Error(`run "npm install --no-save ${name}" first`);
  }
}
