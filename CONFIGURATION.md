# Configuration

Most apps only need to think about three settings.

```js
const kestrel = createKestrel({
  mode: 'enforce',              // or 'monitor'
  keyMismatchAction: 'revoke',  // or 'alert'
  onRisk: (ev) => console.log(ev.type, ev.action),
});
```

Leave any of them out to get the default. A misspelled value stops the app at
startup.

## `mode`: a browser never registered its key

A browser has 60 seconds after login to register a key.

- **`'enforce'`** (default): after that, its requests are refused.
- **`'monitor'`**: its requests are still allowed. Use this while rolling out.

Both record an `unbound_session` event. In both, the user is logged out when the
cookie expires (5 minutes), because without a key it cannot be renewed.

`monitor` changes only this. Reusing an old cookie still ends the session.

## `keyMismatchAction`: a renewal is signed with the wrong key

The renewal is always refused. This setting decides what happens to the session.

- **`'revoke'`** (default): the session ends, and the real user logs in again.
- **`'alert'`**: the session carries on.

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
| `refresh_key_mismatch` | Wrong key | your `keyMismatchAction` |
| `challenge_replay` | A challenge was reused or too old | `alert` |
| `unbound_session` | No key registered in time | `alert` |
| `network_change` | New IP address | `alert` |

Each event also has `userId`, `sessionId`, `at` (time) and `detail` (such as the
IP address).

## Trying settings in the demo

```bash
MODE=monitor KEY_MISMATCH_ACTION=alert npm start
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
| `maxRecentEvents` (returned by `stats()`) | 50 |
| `basePath` (changing it breaks the browser client) | `'/kestrel'` |
| `cookieName` | `'__Host-kestrel'` |
| `secureCookies` (required by a `__Host-` name) | `true` |
| `store` | in memory |
| `now` (clock, for tests) | `Date.now` |
