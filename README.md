# kestrel-session prototype: device-bound sessions for Express

A working prototype of the kestrel-session MVP: session cookies that live 5 minutes and can only be renewed by the device that logged in. A cookie copied off a user's machine stops working at expiry, and reusing an old cookie revokes the session.

## Quick start

```bash
npm install
npm test          # 12 end-to-end tests over real HTTP with real ES256 signatures
npm start         # demo on http://localhost:3000, dashboard JSON at /admin/kestrel-session
```

Requires Node 20 or newer.

## Integrating it (about 5 lines)

```js
import { createSessionManager } from './src/index.js';
const manager = createSessionManager({ onRisk: (ev) => sendToSiem(ev) });

app.use('/kestrel-session', manager.router);           // binding + refresh endpoints
app.post('/login', yourAuth, (req, res) => {
  manager.startSession(req, res, req.user.id);           // after your own login succeeds
  res.json({ ok: true });
});
app.get('/api/*', manager.requireSession, handler);      // req.boundSession.userId is set
```

In the browser (only needed for browsers without DBSC):

```js
import { SessionClient } from '/session-client.js';
await SessionClient.afterLogin();                 // binds a non-extractable key (skips if DBSC bound)
const res = await SessionClient.fetch('/api/me'); // renews the cookie when it expires
```

## How it works

| Step | Chrome with DBSC | Other browsers (session-client.js) |
| --- | --- | --- |
| Login | Server sends `Secure-Session-Registration` | Server sends `kestrel-session-Challenge` and `kestrel-session-Id` |
| Bind | Chrome creates a TPM-backed key, posts a signed JWT to `/kestrel-session/dbsc/start` | session-client.js creates a non-extractable WebCrypto P-256 key, posts a signed JWT to `/kestrel-session/register` |
| Every ~5 min | Chrome calls `/kestrel-session/dbsc/refresh`, gets a 403 challenge, signs it | `SessionClient.fetch` sees `session_expired` or `no_session`, calls `/kestrel-session/refresh`, signs the challenge |
| Result | New short-lived cookie | New short-lived cookie |

Detection runs on every request:

| Signal | Default action |
| --- | --- |
| Refresh signed by a different key | Revoke session |
| Cookie reused after the client rotated past it (10s grace) | Revoke session |
| Challenge replayed or older than 60s | Reject, alert |
| Session still unbound 60s after login | Block (`mode: 'enforce'`) or allow (`'monitor'`), alert |
| Request from a new IP | Alert only |

All events go to `onRisk(event)` and appear in `manager.stats()`.

## Options

`cookieTtlSec` (300), `challengeTtlSec` (60), `bindGraceSec` (60), `sessionMaxAgeSec` (30 days), `rotationGraceSec` (10), `expiredTokenRetentionSec` (1 hour), `maxRecentEvents` (50), `mode` (`'enforce'`), `keyMismatchAction` (`'revoke'`), `basePath` (`'/kestrel-session'`), `cookieName` (`'__Host-kestrel-session'`), `store` (in-memory by default), `onRisk`, `now`. Defaults live in `src/defaults.js`. Call `manager.sweep()` periodically to drop expired entries.

## What was verified

- `npm test`: 12 scenarios including cookie theft, wrong-key refresh, rotated-cookie reuse, challenge replay and expiry, tampered and `alg: none` tokens, logout.
- The browser client was run in headless Google Chrome: it bound a key, refreshed, and the private key could not be exported (`extractable=false`).
- **Not yet verified:** the DBSC path against a real Chrome DBSC handshake. The headers follow the W3C draft and Chrome docs as of 2026, and are tested with a simulated client. Check them against the current spec and a real Chrome on Windows or macOS with a TPM before relying on them.

## Known limits (by design, state them to customers)

- A stolen cookie still works until it expires (5 minutes by default).
- The session-client.js key is software-held in IndexedDB. It stops cookie-only theft, but malware that copies the whole browser profile may copy it too. DBSC and mobile hardware keys are the strong tier.
- Like DBSC, this does not stop malware acting live on the user's device.
- The wrong-key-revokes policy lets someone holding a stolen session id log the real user out. Set `keyMismatchAction: 'alert'` if that trade-off is wrong for you.

## Before production

Persistent store (Redis/Postgres) with TTL sweeping, rate limits on `/kestrel-session/*`, CSRF protection on your own routes, multi-instance testing, a real DBSC test on Chrome, an external security review.

## Layout

```
src/sessions.js            core: binding, refresh, detection, Express router + guard
src/jwt.js                 ES256 proof verification, JWK thumbprints (node:crypto only)
src/store.js               in-memory store (swap for Redis/Postgres)
public/package-name.js     the package name, defined once
public/session-core.js     isomorphic signing core (browser + tests share it)
public/session-client.js   browser fallback client
examples/                  demo server and page
test/                      end-to-end tests
```
