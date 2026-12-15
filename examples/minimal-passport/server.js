// kestrel-session added to an app that already signs people in with Passport.
//   npm install && npm run start:minimal-passport  ->  http://localhost:3000
// In your app, import from 'kestrel-session' instead of '../../src/index.js'.
// For sign-in through OAuth or SAML redirects, see oauth-server.js.

import express from 'express';
import session from 'express-session';
import passport from 'passport';
import { Strategy as LocalStrategy } from 'passport-local';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../src/index.js';
import { signedIn, signOut } from './bound-session.js';

const here = path.dirname(fileURLToPath(import.meta.url));

export function createApp({
  kestrelOptions = {},
  sessionSecret = process.env.SESSION_SECRET || randomBytes(32).toString('hex'),
  secureCookie = false, // set true when you serve over HTTPS
} = {}) {
  const app = express();
  const kestrel = createKestrel(kestrelOptions);
  const auth = new passport.Passport();

  // Stands in for your real check. This one accepts any name and password.
  auth.use(new LocalStrategy((username, password, done) => done(null, { id: username })));
  auth.serializeUser((user, done) => done(null, user.id));
  auth.deserializeUser((id, done) => done(null, { id }));

  app.use(kestrel.config.basePath, kestrel.router);
  app.use(express.static(path.join(here, '../../public'))); // the browser script
  app.use(express.json());
  app.use(session({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: secureCookie },
  }));
  app.use(auth.initialize());
  app.use(auth.session());

  const guard = signedIn(kestrel); // see bound-session.js

  app.post('/login', kestrel.rateLimit, auth.authenticate('local'), async (req, res, next) => {
    try {
      // Passport has made a new session by now. Remember which bound session goes with it.
      const bound = await kestrel.startSession(req, res, req.user.id);
      req.session.kestrelSid = bound.id;
      res.json({ ok: true });
    } catch (e) {
      next(e);
    }
  });

  app.get('/api/me', guard, (req, res) => res.json({ user: req.user.id }));

  app.post('/logout', signOut(kestrel));

  app.get('/', (req, res) => res.sendFile(path.join(here, 'index.html')));

  return { app, kestrel };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { app, kestrel } = createApp();
  const port = process.env.PORT ?? 3000;
  app.listen(port, 'localhost', () => console.log(`Passport example on http://localhost:${port}`));
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
