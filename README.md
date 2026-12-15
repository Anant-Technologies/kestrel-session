# kestrel-session prototype: device-bound sessions for Express

A working prototype of the kestrel-session MVP: session cookies that live 5 minutes and can only be renewed by the device that logged in. A cookie copied off a user's machine stops working at expiry, and reusing an old cookie revokes the session.

## Quick start

```bash
npm install
npm test          # end-to-end tests over real HTTP with real ES256 signatures
npm start         # stolen-cookie demo on http://localhost:3000 (see examples/README.md)
```

Requires Node 20 or newer.

## Integrating it (about 5 lines)

```js
import { createKestrel } from './src/index.js';
const kestrel = createKestrel({ onRisk: (ev) => sendToSiem(ev) });

app.use('/kestrel', kestrel.router);           // binding + refresh endpoints
app.post('/login', yourAuth, async (req, res, next) => {
  try {
    await kestrel.startSession(req, res, req.user.id);   // after your own login succeeds
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/*', kestrel.requireSession, handler);      // req.boundSession.userId is set
```

In the browser (only needed for browsers without DBSC):

```js
import { kestrelClient } from '/session-client.js';
const response = await fetch('/login', init);     // your login call
await kestrelClient.afterLogin({ response });     // binds a non-extractable key (skips if DBSC bound)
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
| Refresh signed by a different key | Reject, alert |
| Cookie reused after the client rotated past it (10s grace) | Revoke session |
| Challenge replayed or older than 60s | Reject, alert |
| Session still unbound 60s after login | Block (`mode: 'enforce'`) or allow (`'monitor'`), alert |
| Key offered more than 60s after login | Reject, alert |
| Request from a new IP | Alert only |

If an old cookie is presented more than 10 seconds (`rotationGraceSec`) after
the browser has renewed it, the session is ended for everyone holding it,
including the real user, who has to sign in again. The server can't tell which of
the two is the thief.

All events go to `onRisk(event)` and appear in `kestrel.stats()`.

## Options

`cookieTtlSec` (300), `challengeTtlSec` (60), `bindGraceSec` (60), `sessionMaxAgeSec` (30 days), `rotationGraceSec` (10), `expiredTokenRetentionSec` (1 hour), `maxRecentEvents` (50), `mode` (`'enforce'`), `keyMismatchAction` (`'alert'`), `rateLimitPerMin` (300), `basePath` (`'/kestrel'`), `cookieName` (`'__Host-kestrel'`), `store` (in-memory by default), `onRisk`, `now`. See [CONFIGURATION.md](CONFIGURATION.md) for every value and what it does. Defaults live in `src/defaults.js`. Call `kestrel.sweep()` periodically to drop expired entries and finished sessions.

## What was verified

- `npm test`: cookie theft, wrong-key refresh, rotated-cookie reuse, challenge replay and expiry, tampered and `alg: none` tokens, logout, extension hooks and a promise-based store.
- The browser client was run in headless Google Chrome: it bound a key, refreshed, and the private key could not be exported (`extractable=false`).
- `PostgresStore` and `RedisStore` were tested against real servers (`test/live-stores.test.js`, skipped unless you set their URLs).
- The DBSC path was tested with a real Chrome. The automated tests use a simulated client.

## Known limits (by design, state them to customers)

- A stolen cookie still works until it expires (5 minutes by default).
- The session-client.js key is software-held in IndexedDB. It stops cookie-only theft, but malware that copies the whole browser profile may copy it too. DBSC and mobile hardware keys are the strong tier.
- Like DBSC, this does not stop malware acting live on the user's device.
- A wrong-key renewal is refused and reported, not revoked. Set `keyMismatchAction: 'revoke'` to end the session instead, when the request also carries that session's cookie.
- `boundWith: 'dbsc'` says how a key was registered. It does not prove the key is in hardware.
- `requireProof` protects sensitive actions on the fallback path only. It signs the method and URL, not the body.

## Before production

A persistent store (`PostgresStore` and `RedisStore` are included), `rateLimit` on your login route, a shared limit if you run several servers, admin authentication on anything that shows `stats()` (it includes session ids, user ids and IP addresses), an error handler that hides stack traces, CSRF protection on your own routes, multi-instance testing, an external security review.

Behind a proxy or load balancer, set Express `trust proxy` to your proxy only: see [Running behind a proxy](CONFIGURATION.md#running-behind-a-proxy).

## Layout

```
src/sessions.js            core: binding, refresh, detection, Express router + guard
src/jwt.js                 ES256 proof verification, JWK thumbprints (node:crypto only)
src/store.js               in-memory store and per-session lock
src/redis-store.js         Redis store
src/postgres-store.js      Postgres store
src/session-expiry.js      when a database store may drop a session
public/namespace.js        prefix for routes, cookie and headers
public/session-core.js     isomorphic signing core (browser + tests share it)
public/session-client.js   browser fallback client
examples/                  demo server and page
test/                      end-to-end tests
```

## License

[Apache License 2.0](LICENSE)
