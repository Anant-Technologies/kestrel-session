# Configuration

Most apps only need to think about three settings.

```js
const kestrel = createKestrel({
  mode: 'enforce',              // or 'monitor'
  keyMismatchAction: 'alert',   // or 'revoke'
  onRisk: (ev) => console.log(ev.type, ev.action),
});
```

Leave any of them out to get the default. A misspelled value stops the app at
startup.

## `mode`: a browser never registered its key

A browser has 60 seconds after login to register a key. After that,
registration is refused in both modes, and the user logs in again to get one.

Registering also needs a one-time value that is sent only with the login
response, so a copied cookie is not enough. In the browser, pass that response:

```js
const response = await fetch('/login', { method: 'POST', body });
await kestrelClient.afterLogin({ response });
```

If your login ends in a redirect, render `startSession(...).registration` into
the page and pass it as `afterLogin({ registration })`. Treat it as a secret.

- **`'enforce'`** (default): after that, its requests are refused.
- **`'monitor'`**: its requests are still allowed. Use this while rolling out.

Both record an `unbound_session` event. In both, the user is logged out when the
cookie expires (5 minutes), because without a key it cannot be renewed.

`monitor` changes only this. Reusing an old cookie still ends the session.

Call `afterLogin` after every sign-in. A sign-in that skips it can leave the
browser renewing the previous session, which matters on a shared browser.

## Reusing an old cookie

If an old cookie is presented more than 10 seconds (`rotationGraceSec`) after
the browser has renewed it, the session is ended for everyone holding it,
including the real user, who has to sign in again. The server can't tell which of
the two is the thief.

No setting turns this off, and it applies in both modes.

## `keyMismatchAction`: a renewal is signed with the wrong key

The renewal is always refused. This setting decides what happens to the session.

- **`'alert'`** (default): the session carries on, so someone who only knows the
  session id cannot log the user out.
- **`'revoke'`**: the session ends, and the real user logs in again.

On the renewal routes, `'revoke'` applies only when the request also carries one
of that session's unexpired cookies, so knowing the session id is not enough.
Otherwise the event is reported as `alert`. A browser drops an expired cookie, so
expect `alert` on most renewals.

## Limits under a flood

- **Stored sessions are not capped.** A flood of sign-ins takes memory or
  database space until the sessions expire. Rate limit your login route.
- **Someone who has a session id can slow its renewal** by sending requests from
  many addresses at once, because each waits for that session's lock. Keep
  session ids out of logs and pages that others can read. With `RedisStore` the
  renewal can also be refused with `busy`, and if that lasts past the cookie's
  lifetime the user has to log in again.

## `onRisk`: be told about suspicious activity

Your function is called with each event. By default nothing happens.

```js
kestrel.setOnRisk((ev) => sendToSiem(ev)); // replace it at any time
```

It only notifies you: it cannot change what Kestrel does, and its errors are
ignored.

| `ev.type` | What happened | `ev.action` |
| --- | --- | --- |
| `rotated_token_reuse` | An old cookie was used again | `revoke` |
| `refresh_key_mismatch` | Wrong key | your `keyMismatchAction`, or `alert` without the session's cookie |
| `challenge_replay` | A challenge was reused or too old | `alert` |
| `unbound_session` | No key registered in time | `alert` |
| `late_bind` | A key was offered after the 60 seconds | `alert` |
| `action_key_mismatch` | A signed action used the wrong key | your `keyMismatchAction` |
| `logout_rejected` | A signed logout failed, so the session is still live | `alert` |
| `network_change` | New IP address | `alert` |

Each event also has `userId`, `sessionId`, `at` (time) and `detail` (such as the
IP address).

## Sensitive actions

A copied cookie works until it expires. For actions such as changing a password,
require a signature from the registered key as well:

```js
app.post('/password', kestrel.requireProof, handler);   // server
await kestrelClient.confirmedFetch('/password', init);  // browser
```

The signature covers the method and URL, not the body. Chrome DBSC sessions
cannot sign from the page, so they get `reauth_required`: ask the user to log in
again (password or passkey).

## Logging out

`await kestrelClient.logout()` deletes the device key only after the server
confirms the session is over. Otherwise it throws `logout_failed`: tell the user
and let them try again.

## Rate limit

Each address may call `/kestrel/*` 300 times a minute (`rateLimitPerMin`, `0`
turns it off). Put the same limit on your login route:

```js
app.post('/login', kestrel.rateLimit, yourAuth, handler);
```

The count is kept in each server process.

The in-memory store keeps at most 100,000 unanswered challenges
(`new MemoryStore({ maxChallenges })`) and drops the oldest beyond that.

## Running behind a proxy

Kestrel uses `req.ip` for its rate limit and `network_change` alerts. Behind a
proxy or load balancer, Express needs to be told about it in your app:

- **No proxy:** leave `trust proxy` unset.
- **Behind a proxy:** set it to your proxy's address or subnet, for example
  `app.set('trust proxy', '10.0.0.0/16')`. Without this, every user appears to
  share the proxy's address.
- **Do not use `true`.** It believes whatever address the visitor sends.
- Allow connections to your app only from the proxy.
- Make sure the proxy adds the visitor's address to `X-Forwarded-For`.

**Check it:** from another machine, send a request through your proxy with a
made-up `X-Forwarded-For: 203.0.113.9`. `req.ip` should show your real address,
not the made-up one.

The demo sets it from `PROXY_HOPS` (a whole number) and leaves it unset otherwise.

## Trying settings in the demo

```bash
MODE=monitor KEY_MISMATCH_ACTION=revoke npm start
```

## Everything else

| Setting | Default |
| --- | --- |
| `cookieTtlSec` (cookie lifetime) | 5 minutes |
| `challengeTtlSec` (time to answer a challenge) | 60 seconds |
| `bindGraceSec` (time to register a key) | 60 seconds |
| `sessionMaxAgeSec` (longest session) | 30 days |
| `rotationGraceSec` (old cookie still accepted) | 10 seconds |
| `expiredTokenRetentionSec` (kept by `sweep()`) | 1 hour |
| `maxRecentEvents` (events kept for `stats()`) | 50 |
| `basePath` (changing it breaks the browser client) | `'/kestrel'` |
| `cookieName` | `'__Host-kestrel'` |
| `secureCookies` (required by a `__Host-` name) | `true` |
| `store` (see below) | in memory |
| `extensions` (see below) | none |
| `rateLimitPerMin` | 300 |
| `now` (clock, for tests) | `Date.now` |

## Calls that return a promise

`startSession`, `revoke`, `stats` and `sweep` must be awaited. `await
startSession(...)` before you send the login response, or the cookie is missing.

## `store`: keep sessions in a database

Methods may return promises. A store needs: `createSession`, `getSession`,
`saveSession`, `listSessions`, `putToken`, `getToken`, `deleteToken`,
`tokensForSession`, `putChallenge`, `takeChallenge`, `withSession` and,
optionally, `sweep`. See `src/store.js`.

Two database stores are built in. Each needs its client library, which you
install yourself.

Postgres (11 or later), with `npm install pg`:

```js
import pg from 'pg';
const store = new PostgresStore(new pg.Pool({ connectionString: process.env.DATABASE_URL }));
await store.init(); // creates the tables if they are missing
const kestrel = createKestrel({ store });
setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
```

Each request that changes a session holds one pool connection while it does so.
PgBouncer must not be in transaction mode, because the lock belongs to a
connection.

A busy or lost session lock answers `503`. `RedisStore` needs a single primary,
not Redis Cluster.

Redis (6.2 or later), with `npm install redis`:

```js
import { createClient } from 'redis';
const client = await createClient({ url: process.env.REDIS_URL }).connect();
const kestrel = createKestrel({ store: new RedisStore(client) });
```

To test both stores against throwaway databases, see the top of
`test/live-stores.test.js`.

If you change `sessionMaxAgeSec`, pass the same value to the store as `maxAgeMs`.

Nothing is removed until you call `kestrel.sweep()`, for example once a minute.
It drops expired cookies and challenges, and sessions that are revoked, too old,
or never registered a key.

- `takeChallenge(c, sessionId)` must read and delete in one step, and only if
  the challenge belongs to that session.
- `withSession(id, fn)` must stop any other change to that session, on any
  server, until `fn` finishes. The in-memory lock covers one process only.

## `extensions`: add your own checks

Each extension has a unique `name` and any of these hooks:

| Hook | When it runs |
| --- | --- |
| `onBind` | A browser registers its key |
| `onChallenge` | A browser asks to renew |
| `onRefresh` | A renewal proof has passed the built-in checks |

A hook receives `session`, `req`, `claims` (sent by the browser), `state` (saved
for this session) and, in `onRefresh`, `challenge` (data kept by `onChallenge`).
It may return:

- `state`: saved for the session (`onBind`, `onRefresh`)
- `data`: kept with the challenge (`onChallenge`)
- `response`: sent back to the browser
- `reject: { error, action }`: refuse, with `action` `'alert'` or `'revoke'`

Claims are signed in `onBind` and `onRefresh`, but not in `onChallenge`, which
anyone holding a session id can trigger. So `onChallenge` cannot change the
session: its `state` is ignored, and its `reject` refuses that one request
without revoking.

`onBind` runs for both kinds of key. Check `session.method`: a `'dbsc'` key
carries no claims, gets no `response`, and runs no later hooks. **The label does
not prove the key is in hardware**, because DBSC gives no proof of that. Someone
who can read the login response can register an ordinary key as `dbsc`. If your
checks must cover every session, reject `dbsc` in `onBind`; the browser then
falls back to WebCrypto.

Do not call `kestrel.revoke` inside a hook; return `reject` instead.

In the browser, add the matching part before `afterLogin()`:

```js
kestrelClient.use({
  name: 'example',
  claims: (state) => state,          // what to sign and send
  update: (reply, state) => reply,   // what to save
});
```
