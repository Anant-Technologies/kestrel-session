# Visual demo: a stolen session cookie

A small Express app protected by kestrel-session. The page walks a visitor
through what happens when their session cookie is stolen, using a simulated thief.

To add the library to your own app, start with [minimal-express](../minimal-express/README.md) instead.

| File | What it is |
| --- | --- |
| `index.html` | The walkthrough: sign in, let the thief copy your cookie, watch what they can do |
| `demo-server.js` | The server: login, a protected `/api/me` and an optional admin dashboard |
| `demo-thief.js` | The simulated thief and each visitor's own view |

The demo login accepts any name. It is not real authentication.

A hosted copy runs at <https://kestrel-session-demo.anantt.com>. It is shared, and a restart clears every
session. Use a made-up name, not a real one. The thief runs on the server, and
the cookie is never sent to the page.

## Setup

You need Node 20 or newer. From the project root:

```bash
npm ci
```

```bash
npm start
```

Open <http://localhost:3000> and follow the steps on the page. `curl` is only
needed for the optional "Try it yourself" boxes.

The cookie lasts 30 seconds so nobody waits long. The library default is 5
minutes. Change it with `COOKIE_TTL_SEC`.

## How the thief works

"Thief copies my cookie" keeps a copy of the visitor's own cookie on the server.
The thief then sends real HTTP requests with it, over a private loopback
listener, so the library answers as it would answer anyone. To renew, the thief
has to make its own key, which is refused. The page never receives the cookie
value.

Each visitor can only steal from themselves and sees only their own alerts.
Copies are dropped after an hour, and thief buttons are limited to 20 a minute
per visitor. All of this is kept in the server's memory, so run one instance.

By default, if an old cookie is presented more than 10 seconds after the browser
has renewed it, the session is ended for both the thief and the real user, who
has to sign in again. The server can't tell which of the two is the thief.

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
npm run start:https
```

Open <https://localhost:3443> and sign in. The certificate and its private key
are saved in `certs/`, which Git ignores.

In Chrome, enable `chrome://flags/#enable-standard-device-bound-session-credentials`
and relaunch. After signing in, the page's "The server" box says "Key held by
Chrome (DBSC)" if Chrome bound the session, or "Key held by this browser" if the
fallback did.

On Linux, Chrome may have no hardware key store to use. For testing only, also
enable `chrome://flags/#enable-bound-session-credentials-software-keys-for-manual-testing`
if your Chrome version has it. Software keys give up DBSC's hardware protection.

## Your name and logo

A hosted copy can show a company name and logo above the page. They come from
settings on the server, so keep the logo file outside the repository:

```bash
BRAND_NAME="Example Ltd" BRAND_LOGO=/path/to/logo.svg BRAND_URL=https://example.com npm start
```

`BRAND_LOGO` is a file on the server or an `https://` address, such as the logo
on your own site (`BRAND_LOGO=https://example.com/images/logo.png`). With an
address, visitors' browsers load the image from that site, and it shows only
while that site is up. All three are optional. Without them the page shows no
branding.

## Admin dashboard

`/admin/kestrel` shows every visitor's sessions and alerts, so it is off unless
you set a token:

```bash
ADMIN_TOKEN=choose-a-long-secret npm start
```

```bash
curl -H 'Authorization: Bearer choose-a-long-secret' http://localhost:3000/admin/kestrel
```

## Before hosting it

- Serve it over HTTPS.
- Behind a proxy or load balancer, set `PROXY_HOPS` to the number of proxies in
  front of the demo, for example `PROXY_HOPS=1`. Without it, every visitor
  appears to share one address and one rate limit. Only a whole number is
  accepted. Check it as described in
  [Running behind a proxy](../../CONFIGURATION.md#running-behind-a-proxy).
- It listens on this machine only. `HOST=0.0.0.0` opens it to other machines.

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
