# Demo: a stolen session cookie

A small Express app protected by kestrel-session. Log in, copy your own session
cookie, and see how far a thief gets with it. It takes about three minutes.

| File | What it is |
| --- | --- |
| `demo-server.js` | The server: login, a protected `/api/me` and a JSON dashboard |
| `index.html` | The page with **Log in**, **Call /api/me** and **Log out** |

The demo login accepts any username. It is not real authentication, so don't
deploy it as it is.

## Setup

You need Node 20 or newer, Google Chrome and `curl`.

From the project root, install and start. `COOKIE_TTL_SEC=60` makes the cookie
last 60 seconds instead of the default 5 minutes, so you don't have to wait as
long:

```bash
npm ci
```

```bash
COOKIE_TTL_SEC=60 npm start
```

## 1. Log in

1. Open <http://localhost:3000>, enter a username and click **Log in**.
2. Wait for `"status": "bound"`. Your browser now holds a private key that the
   server can check.
3. Click **Call /api/me**. It shows your username.

## 2. Steal the cookie

Do this within 60 seconds of logging in.

1. Open DevTools → **Application** → **Cookies** → `http://localhost:3000` and
   copy the value of `__Host-kestrel`.
2. In a second terminal, save it, replacing `PASTE_VALUE`:

```bash
COOKIE='__Host-kestrel=PASTE_VALUE'
```

3. Use it as the thief:

```bash
curl -i -H "Cookie: $COOKIE" http://localhost:3000/api/me
```

You get `200` and your username. A copied cookie **does** work until it expires.

## 3. The stolen cookie expires

1. Wait until 60 seconds after logging in, then run the same `curl` command. You
   get `401` with `session_expired`.
2. In the browser, click **Call /api/me**. It still works, and DevTools shows a
   new cookie value. Only your browser could renew, because only it has the key.

## 4. Reusing the old cookie is caught

1. Wait 15 seconds, then run `curl` again. You get `401` with `revoked`.
2. Click **Call /api/me**. You get `no_session`: the whole session has ended, so
   log in again to start over.

## Run over HTTPS (for Chrome DBSC)

[mkcert](https://github.com/FiloSottile/mkcert) makes a certificate your machine
trusts. 

Install it once. On macOS:

```bash
brew install mkcert
```

On Linux, also install the NSS tools, which `mkcert` needs so that Chrome trusts
the certificate. On Debian or Ubuntu:

```bash
sudo apt install mkcert libnss3-tools
```

On Fedora:

```bash
sudo dnf install mkcert nss-tools
```

On Arch:

```bash
sudo pacman -S mkcert nss
```

If your distribution has no `mkcert` package, download a release from the link
above.

Then, on either system, run this as your normal user (it asks for `sudo` itself
if it needs it), and restart Chrome:

```bash
mkcert -install
```

`mkcert -install` adds a local certificate authority to your system's trusted
list. Keep its key to yourself, and run `mkcert -uninstall` when you no longer
need it.

Then, from the project root:

```bash
npm run cert
```

```bash
COOKIE_TTL_SEC=60 npm run start:https
```

Open <https://localhost:3443> and log in. In the `curl` steps above, use that
address too. The certificate and its private key are saved in `certs/`, which Git
ignores.

In Chrome, enable `chrome://flags/#enable-standard-device-bound-session-credentials`
and relaunch. `"boundWith": "dbsc"` from `/api/me` means Chrome bound the session;
`webcrypto` means the fallback did.

On Linux, Chrome may have no hardware key store to use. For testing only, also
enable `chrome://flags/#enable-bound-session-credentials-software-keys-for-manual-testing`
if your Chrome version has it. Software keys give up DBSC's hardware protection.

## See what the server recorded

- The server terminal shows a line with `rotated_token_reuse revoke`.
- <http://localhost:3000/admin/kestrel> lists the revoked session and the
  event.

## If something differs

| What you see | Likely reason |
| --- | --- |
| `session_expired` on the first `curl` | The 60 seconds had passed. Log out, log in and copy the new value |
| `no_session` on the first `curl` | The value is incomplete, or you logged out, or restarted a server that keeps sessions in memory |
| Everything reset | By default sessions are kept in memory, so restarting the server clears them (see below) |

## What this does not show

- The demo covers the WebCrypto fallback and Chrome's DBSC.
- A thief has access until the cookie expires. Two clients using it at the same
  time is not detected.

The demo listens on this machine only. `HOST=0.0.0.0 ADMIN_TOKEN=<secret> npm start` opens it to other machines, and the dashboard then needs that token.

## Keeping sessions in a database

The demo keeps sessions in memory unless you set one of these. `--no-save` keeps
the library out of the SDK's own `package.json`:

```bash
npm install --no-save pg
DATABASE_URL=postgres://user:password@localhost:5432/dbname npm start
```

```bash
npm install --no-save redis
REDIS_URL=redis://localhost:6379 npm start
```
