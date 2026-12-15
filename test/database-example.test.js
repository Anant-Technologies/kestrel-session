// The database example (examples/minimal-database) against real servers.
// Skipped unless a URL is set, like live-stores.test.js, and it writes to that database.
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { connect, createApp } from '../examples/minimal-database/server.js';
import { exerciseSession } from './helpers/exercise-session.js';

const { KESTREL_TEST_DATABASE_URL: databaseUrl, KESTREL_TEST_REDIS_URL: redisUrl } = process.env;

for (const [name, options, variable] of [
  ['Redis', { redisUrl }, 'KESTREL_TEST_REDIS_URL'],
  ['Postgres', { databaseUrl }, 'KESTREL_TEST_DATABASE_URL'],
]) {
  const url = options.redisUrl ?? options.databaseUrl;
  test(`the database example works with ${name}`, { skip: !url && `${variable} not set` }, async (t) => {
    const { store, close } = await connect({ ...options, prefix: `ex_${randomBytes(4).toString('hex')}` });
    t.after(close);
    const { app, kestrel } = createApp(store);
    const server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    t.after(() => server.close());
    await exerciseSession(`http://127.0.0.1:${server.address().port}`, kestrel);
  });
}
