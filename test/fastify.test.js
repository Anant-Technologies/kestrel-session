// The Fastify example (examples/minimal-fastify), driven over HTTP.
import { test } from 'node:test';
import { createApp, kestrel } from '../examples/minimal-fastify/server.js';
import { exerciseSession } from './helpers/exercise-session.js';

test('the Fastify example registers, protects, renews and signs out', async (t) => {
  const app = await createApp();
  const url = await app.listen({ port: 0, host: '127.0.0.1' });
  t.after(() => app.close());
  await exerciseSession(url, kestrel);
});
