// Demo: an Express app with device-bound sessions.
//   npm install && npm start  ->  http://localhost:3000
//   npm run cert && npm run start:https  ->  https://localhost:3443
// Log in, then open the dashboard at /admin/<package-name> to see bindings and risk events.
// (Demo login accepts any username; plug in your real auth here.)

import express from 'express';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSessionManager, PACKAGE_NAME } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', 'loopback');

const manager = createSessionManager({
  // Shorten for a quicker demo: COOKIE_TTL_SEC=60 npm start. Unset uses the library default.
  cookieTtlSec: process.env.COOKIE_TTL_SEC ? Number(process.env.COOKIE_TTL_SEC) : undefined,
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

const useHttps = process.argv.includes('--https');
const port = process.env.PORT ?? (useHttps ? 3443 : 3000);
const ready = () => console.log(`${PACKAGE_NAME} demo on ${useHttps ? 'https' : 'http'}://localhost:${port}`);

if (useHttps) {
  const certDir = process.env.CERT_DIR ?? path.join(here, '../certs');
  let tls;
  try {
    tls = {
      key: fs.readFileSync(path.join(certDir, 'localhost-key.pem')),
      cert: fs.readFileSync(path.join(certDir, 'localhost.pem')),
    };
  } catch {
    console.error(`No certificate in ${certDir}. Run "npm run cert" first.`);
    process.exit(1);
  }
  https.createServer(tls, app).listen(port, ready);
} else {
  app.listen(port, ready);
}
