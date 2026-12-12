// Demo: an Express app with device-bound sessions.
//   npm install && npm start  ->  http://localhost:3000
// Log in, then open the dashboard at /admin/<package-name> to see bindings and risk events.
// (Demo login accepts any username; plug in your real auth here.)

import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSessionManager, PACKAGE_NAME } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', 'loopback');

const manager = createSessionManager({
  cookieTtlSec: 300,
  onRisk: (ev) => console.log(`[${PACKAGE_NAME} risk]`, ev.type, ev.action, ev.sessionId?.slice(0, 8)),
});

app.use(manager.config.basePath, manager.router);
app.use(express.static(path.join(here, '../public')));
app.use(express.json());

app.post('/login', (req, res) => {
  const user = String(req.body?.username ?? '').trim();
  if (!user) return res.status(400).json({ error: 'username required' });
  // ...verify password / passkey / OAuth here...
  const s = manager.startSession(req, res, user);
  res.json({ ok: true, sid: s.id });
});

app.get('/api/me', manager.requireSession, (req, res) => {
  res.json({ user: req.boundSession.userId, boundWith: req.boundSession.method });
});

// Demo only: protect this with admin auth in a real app.
app.get(`/admin/${PACKAGE_NAME}`, (req, res) => res.json(manager.stats()));

app.get('/', (req, res) => res.sendFile(path.join(here, 'index.html')));

const port = process.env.PORT ?? 3000;
app.listen(port, () => console.log(`${PACKAGE_NAME} demo on http://localhost:${port}`));
