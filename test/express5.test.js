// The library mounted in a plain Express 5 app. express5 is Express 5 under another name.
import { test } from 'node:test';
import express from 'express5';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../src/index.js';
import { exerciseSession } from './helpers/exercise-session.js';

const at = (path) => fileURLToPath(new URL(path, import.meta.url));

test('a plain Express 5 app registers, protects, renews and signs out', async (t) => {
  const kestrel = createKestrel();
  const app = express();
  app.use('/kestrel', kestrel.router);
  app.use(express.static(at('../public')));
  app.post('/login', kestrel.rateLimit, express.json(), async (req, res) => {
    const user = String(req.body?.username ?? '').trim();
    if (!user) return res.status(400).json({ error: 'username required' });
    await kestrel.startSession(req, res, user);
    res.json({ ok: true });
  });
  app.get('/api/me', kestrel.requireSession, (req, res) => res.json({ user: req.boundSession.userId }));
  app.get('/', (req, res) => res.sendFile(at('../examples/minimal-express/index.html')));

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  await exerciseSession(`http://127.0.0.1:${server.address().port}`, kestrel);
});
