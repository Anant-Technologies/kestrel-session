# kestrel-session

Device-bound sessions for Node web apps, so that a copied session cookie soon stops working.

> **Status:** a working prototype. It has not had an external security review.
>
> **Works with:** Express 4 and 5, NestJS 12 (on its Express adapter) and Fastify 5 (with a [small adapter](examples/minimal-fastify/README.md)), on Node 20 or newer, with any front-end framework. Next.js and servers in other languages are not supported.

## The problem

Most sites keep you signed in with a session cookie, and whoever holds the cookie is treated as you. Passkeys and two-factor login protect the sign-in, but not the cookie issued after it. Malware that copies the cookie can use it from another machine, often for days or weeks.

## What kestrel-session does

- **Short-lived cookies.** A cookie lasts 5 minutes by default.
- **Renewal tied to the device.** A new cookie needs a signature from a private key held by the user's browser. Only the public key is on your server.
- **Old cookies end the session.** If a cookie comes back after the browser has renewed it, the session is revoked.
- **Works across browsers.** It uses Chrome's Device Bound Session Credentials (DBSC) where available, and a WebCrypto key elsewhere.

You keep your own login. kestrel-session takes over once it succeeds, and runs inside your server, so session cookies don't pass through a third party.

## Try the demo

The demo walks through what happens when your session cookie is stolen.

**Online:** <https://kestrel-session-demo.anantt.com>. It is shared and restarts now and then, which clears every session. Sign in with any made-up name. The thief is simulated on the server.

**On your machine:** from a copy of this repository, with Node 20 or newer:

```bash
npm install
npm start         # http://localhost:3000
```

See [the visual demo guide](examples/visual-demo/README.md).

## Install

Download a release and install it in your app:

```bash
npm install https://github.com/Anant-Technologies/kestrel-session/releases/download/v0.1.0/kestrel-session-0.1.0.tgz
```

## Add it to your app

For a complete app you can run, see [examples/minimal-express](examples/minimal-express/README.md).

On the server:

```js
import express from 'express';
import { createKestrel } from 'kestrel-session';

const kestrel = createKestrel({ onRisk: (ev) => console.log(ev.type, ev.action) });

app.use('/kestrel', kestrel.router);                             // binding and renewal routes
app.use(express.static('node_modules/kestrel-session/public'));  // the browser script

app.post('/login', kestrel.rateLimit, yourAuth, async (req, res, next) => {
  try {
    await kestrel.startSession(req, res, req.user.id);           // after your own login succeeds
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/me', kestrel.requireSession, (req, res) => {
  res.json({ user: req.boundSession.userId });
});
```

In the browser:

```js
import { kestrelClient } from '/session-client.js';

const response = await fetch('/login', init);     // your login call
await kestrelClient.afterLogin({ response });     // creates and registers the key, unless DBSC did
const res = await kestrelClient.fetch('/api/me'); // renews the cookie when it has expired
```

Call `afterLogin` after **every** sign-in, including a second user's in the same
browser. It discards the key saved for the previous session; a sign-in that skips
it can leave the browser renewing that session.

Serve your app over HTTPS. The cookie and the browser's crypto both require it,
except on `localhost`.

Using something else? See the examples for [Passport](examples/minimal-passport/README.md) (its own login cookie needs guarding too), [NestJS](examples/minimal-nestjs/README.md), [Fastify](examples/minimal-fastify/README.md), and for [Redis or Postgres](examples/minimal-database/README.md).

## How it works

| Step | Chrome with DBSC | Other browsers (session-client.js) |
| --- | --- | --- |
| Login | Server sends `Secure-Session-Registration` | Server sends `kestrel-Challenge` and `kestrel-Id` |
| Bind | Chrome creates a hardware-held key and posts a signed JWT to `/kestrel/dbsc/start` | The script creates a non-extractable WebCrypto P-256 key and posts a signed JWT to `/kestrel/register` |
| Renew, about every 5 minutes | Chrome calls `/kestrel/dbsc/refresh` and signs the challenge it gets | The script calls `/kestrel/refresh` and signs the challenge |
| Result | New short-lived cookie | New short-lived cookie |

### What it detects

| Signal | Default action |
| --- | --- |
| Renewal signed with the wrong key | Refuse, alert |
| Old cookie used after the browser renewed it (10s grace) | Revoke session |
| Challenge replayed or older than 60s | Refuse, alert |
| No key registered 60s after login | Block (`mode: 'enforce'`) or allow (`'monitor'`), alert |
| Key offered more than 60s after login | Refuse, alert |
| Request from a new IP address | Alert only |

Revoking ends the session for everyone holding it, including the real user, who has to sign in again. The server can't tell which of the two is the thief.

All events go to `onRisk(event)` and appear in `kestrel.stats()`.

## Options

The common ones, with their defaults:

| Option | Default | What it sets |
| --- | --- | --- |
| `cookieTtlSec` | 300 | How long a cookie lasts, in seconds |
| `mode` | `'enforce'` | What happens to a browser that never registers a key |
| `keyMismatchAction` | `'alert'` | What a wrong-key renewal does to the session |
| `rateLimitPerMin` | 300 | Requests allowed from one address |
| `store` | in memory | Where sessions are kept: `PostgresStore` and `RedisStore` are included |
| `onRisk` | none | Your function for security events |

See [CONFIGURATION.md](CONFIGURATION.md) for every option. Call `kestrel.sweep()` periodically to drop expired entries and finished sessions.

## What it does not stop

- A stolen cookie works until it expires.
- Outside DBSC, the key is held in software. Malware that copies the whole browser profile may copy the key too, and can then renew the session unnoticed.
- Malware acting on the user's device while they are signed in.
- Someone who can read your login response can register their own key.
- `boundWith: 'dbsc'` says how a key was registered. It does not prove the key is in hardware.
- `requireProof`, for sensitive actions, works with the WebCrypto key only. It signs the method and URL, not the body.

## Before production

- Use a persistent store.
- Put `kestrel.rateLimit` on your login route, and share the limit if you run several servers.
- Protect anything that shows `stats()`: it includes session ids, user ids and IP addresses.
- Hide stack traces in error replies, and protect your own routes against CSRF.
- Behind a proxy or load balancer, set Express `trust proxy` to your proxy only: see [Running behind a proxy](CONFIGURATION.md#running-behind-a-proxy).
- Test with several instances, and get an external security review.

## Testing

```bash
npm test
```

The tests run over real HTTP with real ES256 signatures, covering cookie theft, wrong-key renewal, old-cookie reuse, challenge replay and expiry, and tampered tokens. The Redis and Postgres tests run when you give them a server: see `test/live-stores.test.js`. The DBSC path has also been tried with a real Chrome; the automated tests simulate it.

## Layout

```
src/        server library: sessions, proof checks and stores
public/     browser script
examples/   minimal apps (Express, Passport, NestJS, Fastify, database) and visual-demo
test/       automated tests
```

## Paid add-on: kestrel-session-lineage

This library stops a copied cookie once it expires. A copied key is harder to spot, for example when malware takes the whole browser profile. **kestrel-session-lineage** is a commercial add-on that detects copied keys. It plugs into this library through its extension points, so your existing integration stays as it is.

For more information, email [kestrel-session-lineage-info@anantt.com](mailto:kestrel-session-lineage-info@anantt.com).

## License

The library in this repository is free to use under the
[Apache License 2.0](LICENSE). The add-on is licensed separately.
