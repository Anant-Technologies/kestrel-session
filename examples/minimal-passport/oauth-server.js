// kestrel-session with a redirect sign-in (OAuth 2.0 here; after SAML the callback does the same).
//   npm install && npm run start:minimal-passport-oauth  ->  http://localhost:3000
//
// After a redirect there is no fetch() response for the browser script to read,
// so the callback page hands it the registration that startSession returns.
//
// The "provider" routes stand in for Google, Okta and the like, so that this
// runs without an account. They check nothing: never copy them into an app.

import express from 'express';
import session from 'express-session';
import passport from 'passport';
import OAuth2Strategy from 'passport-oauth2';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../src/index.js';
import { signedIn, signOut } from './bound-session.js';

const file = (name) => fileURLToPath(new URL(name, import.meta.url));

export function createApp({
  baseUrl, // where this app is reached, for the provider's addresses
  kestrelOptions = {},
  sessionSecret = process.env.SESSION_SECRET || randomBytes(32).toString('hex'),
  secureCookie = false, // set true when you serve over HTTPS
}) {
  const app = express();
  const kestrel = createKestrel(kestrelOptions);
  const auth = new passport.Passport();

  const strategy = new OAuth2Strategy({
    authorizationURL: `${baseUrl}/demo-provider/authorize`,
    tokenURL: `${baseUrl}/demo-provider/token`,
    callbackURL: `${baseUrl}/auth/callback`,
    clientID: 'example-client',
    clientSecret: 'example-secret',
    state: true, // stops another site from finishing a sign-in in your browser
  }, (accessToken, refreshToken, profile, done) => done(null, { id: profile.id }));
  strategy.userProfile = (accessToken, done) => {
    fetch(`${baseUrl}/demo-provider/userinfo`, { headers: { Authorization: `Bearer ${accessToken}` } })
      .then((r) => r.json())
      .then((profile) => done(null, profile), done);
  };
  auth.use(strategy);
  auth.serializeUser((user, done) => done(null, user.id));
  auth.deserializeUser((id, done) => done(null, { id }));

  app.use(kestrel.config.basePath, kestrel.router);
  app.use(express.static(file('../../public'))); // the browser script
  app.use('/demo-provider', demoProvider());
  app.use(session({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: secureCookie },
  }));
  app.use(auth.initialize());
  app.use(auth.session());

  app.get('/auth/login', kestrel.rateLimit, auth.authenticate('oauth2'));

  app.get('/auth/callback', kestrel.rateLimit, auth.authenticate('oauth2', { failureRedirect: '/' }), async (req, res, next) => {
    try {
      const bound = await kestrel.startSession(req, res, req.user.id);
      req.session.kestrelSid = bound.id;
      res.set('Cache-Control', 'no-store'); // the page carries a one-time value
      res.send(registerPage(bound.registration));
    } catch (e) {
      next(e);
    }
  });

  app.get('/api/me', signedIn(kestrel), (req, res) => res.json({ user: req.user.id }));
  app.post('/logout', signOut(kestrel));
  app.get('/', (req, res) => res.sendFile(file('oauth.html')));

  return { app, kestrel };
}

/** Register the device key, then go to the app. `<` is escaped so data cannot end the script. */
const registerPage = (registration) => `<!doctype html>
<meta charset="utf-8">
<title>Signing you in</title>
<p id="out">Signing you in...</p>
<script type="application/json" id="registration">${JSON.stringify(registration).replace(/</g, '\\u003c')}</script>
<script type="module">
  import { kestrelClient } from '/session-client.js';
  const registration = JSON.parse(document.getElementById('registration').textContent);
  kestrelClient.afterLogin({ registration })
    .then(() => location.replace('/'))
    .catch(() => { document.getElementById('out').textContent = 'Sign-in could not be completed. Go back and try again.'; });
</script>`;

/** A stand-in identity provider, only for this example. */
function demoProvider() {
  const router = express.Router();
  const codes = new Map(); // one-time codes -> user name
  const tokens = new Map(); // access tokens -> user name
  router.get('/authorize', (req, res) => {
    const { redirect_uri: back, state, as } = req.query;
    if (!as) {
      const hidden = Object.entries(req.query).map(([k, v]) => `<input type="hidden" name="${escape(k)}" value="${escape(v)}">`).join('');
      return res.send(`<!doctype html><title>Example provider</title><h1>Example provider</h1>
        <form>${hidden}<input name="as" placeholder="Name" aria-label="Name" required> <button>Continue</button></form>`);
    }
    const code = randomBytes(16).toString('hex');
    codes.set(code, String(as).slice(0, 40));
    const url = new URL(back);
    url.search = new URLSearchParams({ code, state }).toString();
    res.redirect(url.href);
  });
  router.post('/token', express.urlencoded({ extended: false }), (req, res) => {
    const user = codes.get(req.body.code);
    if (!codes.delete(req.body.code)) return res.status(400).json({ error: 'invalid_grant' });
    const token = randomBytes(16).toString('hex');
    tokens.set(token, user);
    res.json({ access_token: token, token_type: 'Bearer' });
  });
  router.get('/userinfo', (req, res) => {
    const id = tokens.get((req.get('Authorization') ?? '').replace(/^Bearer /, ''));
    return id ? res.json({ id }) : res.status(401).json({ error: 'invalid_token' });
  });
  return router;
}

const escape = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

if (process.argv[1] === file('oauth-server.js')) {
  const port = process.env.PORT ?? 3000;
  const { app, kestrel } = createApp({ baseUrl: `http://localhost:${port}` });
  app.listen(port, 'localhost', () => console.log(`Passport redirect example on http://localhost:${port}`));
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
