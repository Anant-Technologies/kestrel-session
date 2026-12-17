// Demo: what happens when someone steals your session cookie.
//   npm install && npm start                ->  http://localhost:3000
//   npm run cert && npm run start:https     ->  https://localhost:3443
// The page walks a visitor through it, with a simulated thief (demo-thief.js).
// To add the library to your own app, read ../minimal-express/server.js instead.
// The cookie lasts 30 seconds here so nobody waits long (the library default is 300).
// (Demo login accepts any username; plug in your real auth here.)

import express from 'express';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKestrel, NAMESPACE } from '../../src/index.js';
import { storeFromEnv } from './store-from-env.js';
import { createThiefDemo } from './demo-thief.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const app = express();
// 'trust proxy' is unset unless PROXY_HOPS is: without a proxy, it would let clients
// fake their address with X-Forwarded-For and get round the rate limit. Behind a
// proxy, see "Running behind a proxy" in CONFIGURATION.md.
// PROXY_HOPS=1 behind one proxy. Only a whole number: "true" would believe any
// address a visitor sends.
const proxyHops = process.env.PROXY_HOPS ?? '';
if (proxyHops !== '') {
  if (!/^[1-9]\d?$/.test(proxyHops)) throw new Error('PROXY_HOPS must be a whole number from 1 to 99');
  app.set('trust proxy', Number(proxyHops));
}

// The thief calls this app over a private loopback listener, so it works the same
// with HTTPS or behind a hosting service.
let thiefUrl;
const demo = createThiefDemo({ getKestrel: () => kestrel, baseUrl: () => thiefUrl });

const kestrel = createKestrel({
  store: await storeFromEnv(), // REDIS_URL or DATABASE_URL; otherwise in memory
  cookieTtlSec: Number(process.env.COOKIE_TTL_SEC || 30),
  // Every visitor's simulated thief calls from one address, so allow more than usual.
  rateLimitPerMin: 1200,
  // Try other behaviour without editing code, e.g. MODE=monitor KEY_MISMATCH_ACTION=revoke npm start
  mode: process.env.MODE || undefined,
  keyMismatchAction: process.env.KEY_MISMATCH_ACTION || undefined,
  onRisk: (ev) => {
    demo.record(ev);
    console.log(`[${NAMESPACE} risk]`, ev.type, ev.action, ev.sessionId?.slice(0, 8));
  },
});

app.use(kestrel.config.basePath, kestrel.router);
app.use(express.static(path.join(here, '../../public')));
app.use(express.json());

app.post('/login', kestrel.rateLimit, async (req, res, next) => {
  const user = String(req.body?.username ?? '').trim().slice(0, 40);
  if (!user) return res.status(400).json({ error: 'username required' });
  // ...verify password / passkey / OAuth here...
  try {
    const s = await kestrel.startSession(req, res, user);
    demo.remember(req, res, s.id);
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

app.use('/demo', demo.router);

// The demo listens on this machine only. Set HOST=0.0.0.0 to reach it from elsewhere.
const host = process.env.HOST || 'localhost';

// Shows every visitor's session ids, names and addresses, so it is off unless
// ADMIN_TOKEN is set. Use real admin auth in a real app.
app.get(`/admin/${NAMESPACE}`, async (req, res, next) => {
  const token = process.env.ADMIN_TOKEN;
  if (!token) return res.status(404).json({ error: 'not_found' });
  if (req.get('Authorization') !== `Bearer ${token}`) return res.status(401).json({ error: 'admin_auth_required' });
  try {
    res.json(await kestrel.stats());
  } catch (e) {
    next(e);
  }
});

// Optional branding for a hosted copy. Set it on the server, so no company name or
// logo is kept in the repository.
// BRAND_LOGO is a file on this machine, or an https:// address such as your own site's logo.
const logoSetting = process.env.BRAND_LOGO ?? '';
if (/^http:\/\//i.test(logoSetting)) {
  console.error('BRAND_LOGO: use an https:// address or a file path');
  process.exit(1);
}
const logoUrl = /^https:\/\//i.test(logoSetting) ? logoSetting : null;
const brand = {
  name: process.env.BRAND_NAME || null,
  url: /^https?:\/\//.test(process.env.BRAND_URL ?? '') ? process.env.BRAND_URL : null,
  logoFile: logoSetting && !logoUrl ? path.resolve(logoSetting) : null,
};
if (brand.logoFile && !fs.existsSync(brand.logoFile)) {
  console.error(`BRAND_LOGO: no file at ${brand.logoFile}`);
  process.exit(1);
}
app.get('/brand', (req, res) => res.json({ name: brand.name, url: brand.url, logo: logoUrl ?? (brand.logoFile ? '/brand/logo' : null) }));
if (brand.logoFile) app.get('/brand/logo', (req, res) => res.sendFile(brand.logoFile));

app.get('/', (req, res) => res.sendFile(path.join(here, 'index.html')));

// Reply to errors without stack traces or file paths.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = (err.status >= 400 && err.status < 500) || err.status === 503 ? err.status : 500;
  if (status >= 500) console.error(err);
  const error = { 500: 'server_error', 503: 'busy' }[status] ?? 'bad_request';
  res.status(status).json({ error });
});

setInterval(() => {
  demo.sweep();
  kestrel.sweep().catch(console.error);
}, 60_000).unref();

const internal = app.listen(0, '127.0.0.1', () => { thiefUrl = `http://127.0.0.1:${internal.address().port}`; });

const useHttps = process.argv.includes('--https');
const port = process.env.PORT ?? (useHttps ? 3443 : 3000);
const ready = () => console.log(`${NAMESPACE} demo on ${useHttps ? 'https' : 'http'}://localhost:${port}`);

if (useHttps) {
  const certDir = process.env.CERT_DIR ?? path.join(here, '../../certs');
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
