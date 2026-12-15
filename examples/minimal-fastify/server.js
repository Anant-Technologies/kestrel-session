// The least you need to add kestrel-session to a Fastify app.
//   npm install && npm run start:minimal-fastify  ->  http://localhost:3000
// In your app, import from 'kestrel-session' and serve the browser script from
// 'node_modules/kestrel-session/public'.
import Fastify from 'fastify';
import fastifyExpress from '@fastify/express';
import express from 'express';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../src/index.js';
import { asPreHandler, startSession } from './kestrel-fastify.js';

const file = (name) => fileURLToPath(new URL(name, import.meta.url));

export const kestrel = createKestrel();
const requireSession = asPreHandler(kestrel.requireSession); // put this on your routes
const rateLimit = asPreHandler(kestrel.rateLimit);

export async function createApp() {
  const app = Fastify();
  await app.register(fastifyExpress);
  app.use('/kestrel', kestrel.router);              // register, renew and sign out
  app.use(express.static(file('../../public')));    // the browser script

  app.post('/login', { preHandler: rateLimit }, async (request, reply) => {
    // Replace this with your own login check. This one accepts any name.
    const user = String(request.body?.username ?? '').trim();
    if (!user) return reply.code(400).send({ error: 'username required' });
    await startSession(kestrel, request, reply, user); // after your login succeeds
    return { ok: true };
  });

  app.get('/api/me', { preHandler: requireSession }, async (request) => ({ user: request.boundSession.userId }));

  app.get('/', async (request, reply) => {
    reply.type('text/html');
    return readFile(file('../minimal-express/index.html')); // the same page as minimal-express
  });

  return app;
}

if (process.argv[1] === file('server.js')) {
  const app = await createApp();
  const port = Number(process.env.PORT ?? 3000);
  await app.listen({ port, host: 'localhost' });
  console.log(`Open http://localhost:${port}`);
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
