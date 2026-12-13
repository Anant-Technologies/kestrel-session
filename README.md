# kestrel-session prototype: device-bound sessions for Express

A working prototype of the kestrel-session MVP: session cookies that live 5 minutes and can only be renewed by the device that logged in. A cookie copied off a user's machine stops working at expiry, and reusing an old cookie revokes the session.

## Quick start

```bash
npm install
npm test          # 12 end-to-end tests over real HTTP with real ES256 signatures
npm start         # demo on http://localhost:3000, dashboard JSON at /admin/kestrel
```

Requires Node 20 or newer.

## Integrating it (about 5 lines)

```js
import { createKestrel } from './src/index.js';
const kestrel = createKestrel({ onRisk: (ev) => sendToSiem(ev) });

app.use('/kestrel', kestrel.router);           // binding + refresh endpoints
app.post('/login', yourAuth, (req, res) => {
  kestrel.startSession(req, res, req.user.id);           // after your own login succeeds
  res.json({ ok: true });
});
app.get('/api/*', kestrel.requireSession, handler);      // req.boundSession.userId is set
```

In the browser (only needed for browsers without DBSC):

```js
import { kestrelClient } from '/session-client.js';
await kestrelClient.afterLogin();                 // binds a non-extractable key (skips if DBSC bound)
const res = await kestrelClient.fetch('/api/me'); // renews the cookie when it expires
```

## How it works

| Step | Chrome with DBSC | Other browsers (session-client.js) |
| --- | --- | --- |
| Login | Server sends `Secure-Session-Registration` | Server sends `kestrel-Challenge` and `kestrel-Id` |
| Bind | Chrome creates a TPM-backed key, posts a signed JWT to `/kestrel/dbsc/start` | session-client.js creates a non-extractable WebCrypto P-256 key, posts a signed JWT to `/kestrel/register` |
| Every ~5 min | Chrome calls `/kestrel/dbsc/refresh`, gets a 403 challenge, signs it | `kestrelClient.fetch` sees `session_expired` or `no_session`, calls `/kestrel/refresh`, signs the challenge |
| Result | New short-lived cookie | New short-lived cookie |

Detection runs on every request:

| Signal | Default action |
| --- | --- |
| Refresh signed by a different key | Revoke session |
| Cookie reused after the client rotated past it (10s grace) | Revoke session |
| Challenge replayed or older than 60s | Reject, alert |
| Session still unbound 60s after login | Block (`mode: 'enforce'`) or allow (`'monitor'`), alert |
| Request from a new IP | Alert only |

All events go to `onRisk(event)` and appear in `kestrel.stats()`.

## Options

`cookieTtlSec` (300), `challengeTtlSec` (60), `bindGraceSec` (60), `sessionMaxAgeSec` (30 days), `rotationGraceSec` (10), `expiredTokenRetentionSec` (1 hour), `maxRecentEvents` (50), `mode` (`'enforce'`), `keyMismatchAction` (`'revoke'`), `basePath` (`'/kestrel'`), `cookieName` (`'__Host-kestrel'`), `store` (in-memory by default), `onRisk`, `now`. See [CONFIGURATION.md](CONFIGURATION.md) for every value and what it does. Defaults live in `src/defaults.js`. Call `kestrel.sweep()` periodically to drop expired entries.

## What was verified

- `npm test`: 12 scenarios including cookie theft, wrong-key refresh, rotated-cookie reuse, challenge replay and expiry, tampered and `alg: none` tokens, logout.
- The browser client was run in headless Google Chrome: it bound a key, refreshed, and the private key could not be exported (`extractable=false`).
- The DBSC path against a real Chrome DBSC handshake. The headers follow the W3C draft and Chrome docs as of 2026, and are tested with a simulated client. Checked them against the current spec and a real Chrome on macOS with a TPM.

## Known limits (by design, state them to customers)

- A stolen cookie still works until it expires (5 minutes by default).
- The session-client.js key is software-held in IndexedDB. It stops cookie-only theft, but malware that copies the whole browser profile may copy it too. DBSC and mobile hardware keys are the strong tier.
- Like DBSC, this does not stop malware acting live on the user's device.
- The wrong-key-revokes policy lets someone holding a stolen session id log the real user out. Set `keyMismatchAction: 'alert'` if that trade-off is wrong for you.

## Before production

Persistent store (Redis/Postgres) with TTL sweeping, rate limits on `/kestrel/*`, CSRF protection on your own routes, multi-instance testing, a real DBSC test on Chrome, an external security review.

## Layout

```
src/sessions.js            core: binding, refresh, detection, Express router + guard
src/jwt.js                 ES256 proof verification, JWK thumbprints (node:crypto only)
src/store.js               in-memory store (swap for Redis/Postgres)
public/namespace.js        prefix for routes, cookie and headers
public/session-core.js     isomorphic signing core (browser + tests share it)
public/session-client.js   browser fallback client
examples/                  demo server and page
test/                      end-to-end tests
```

## License

[Apache License 2.0](LICENSE)
