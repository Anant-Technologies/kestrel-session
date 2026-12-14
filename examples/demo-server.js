// Demo: an Express app with device-bound sessions.
//   COOKIE_TTL_SEC=60 npm install && npm start  ->  http://localhost:3000
//   COOKIE_TTL_SEC=60 npm run cert && npm run start:https  ->  https://localhost:3443
// Log in, then open the dashboard at /admin/kestrel to see bindings and risk events.
// (Demo login accepts any username; plug in your real auth here.)

import express from 'express';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKestrel, NAMESPACE } from '../src/index.js';
import { storeFromEnv } from './store-from-env.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const app = express();
// Set only behind a proxy (TRUST_PROXY=loopback). Without one, clients could fake
// their address with X-Forwarded-For and get round the rate limit.
if (process.env.TRUST_PROXY) app.set('trust proxy', process.env.TRUST_PROXY);

const kestrel = createKestrel({
  store: await storeFromEnv(), // REDIS_URL or DATABASE_URL; otherwise in memory
  // Shorten for a quicker demo: COOKIE_TTL_SEC=60 npm start. Unset uses the library default which is 300 seconds.
  cookieTtlSec: process.env.COOKIE_TTL_SEC ? Number(process.env.COOKIE_TTL_SEC) : undefined,
  // Try other behaviour without editing code, e.g. MODE=monitor KEY_MISMATCH_ACTION=revoke npm start
  mode: process.env.MODE || undefined,
  keyMismatchAction: process.env.KEY_MISMATCH_ACTION || undefined,
  onRisk: (ev) => console.log(`[${NAMESPACE} risk]`, ev.type, ev.action, ev.sessionId?.slice(0, 8)),
});

app.use(kestrel.config.basePath, kestrel.router);
app.use(express.static(path.join(here, '../public')));
app.use(express.json());

app.post('/login', kestrel.rateLimit, async (req, res, next) => {
  const user = String(req.body?.username ?? '').trim();
  if (!user) return res.status(400).json({ error: 'username required' });
  // ...verify password / passkey / OAuth here...
  try {
    const s = await kestrel.startSession(req, res, user);
    res.json({ ok: true, sid: s.id });
  } catch (e) {
    next(e);
  }
});

app.get('/api/me', kestrel.requireSession, (req, res) => {
  res.json({ user: req.boundSession.userId, boundWith: req.boundSession.method });
});

// A sensitive action: needs a fresh signature, not just the cookie.
app.post('/api/transfer', kestrel.requireProof, (req, res) => res.json({ ok: true }));

// The demo listens on this machine only. Set HOST=0.0.0.0 to reach it from elsewhere;
// the dashboard then also needs "Authorization: Bearer $ADMIN_TOKEN".
const host = process.env.HOST || 'localhost';
const localOnly = ['localhost', '127.0.0.1', '::1'].includes(host);

// Events carry session ids, user names and IPs: use real admin auth in a real app.
app.get(`/admin/${NAMESPACE}`, async (req, res, next) => {
  const token = process.env.ADMIN_TOKEN;
  if (!localOnly && !(token && req.get('Authorization') === `Bearer ${token}`)) {
    return res.status(401).json({ error: 'admin_auth_required' });
  }
  try {
    res.json(await kestrel.stats());
  } catch (e) {
    next(e);
  }
});

app.get('/', (req, res) => res.sendFile(path.join(here, 'index.html')));

// Reply to errors without stack traces or file paths.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = (err.status >= 400 && err.status < 500) || err.status === 503 ? err.status : 500;
  if (status >= 500) console.error(err);
  const error = { 500: 'server_error', 503: 'busy' }[status] ?? 'bad_request';
  res.status(status).json({ error });
});

setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();

const useHttps = process.argv.includes('--https');
const port = process.env.PORT ?? (useHttps ? 3443 : 3000);
const ready = () => console.log(`${NAMESPACE} demo on ${useHttps ? 'https' : 'http'}://localhost:${port}`);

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
  https.createServer(tls, app).listen(port, host, ready);
} else {
  app.listen(port, host, ready);
}
