// kestrel-session added to an app that already signs people in with Passport.
//   npm install && npm run start:minimal-passport  ->  http://localhost:3000
// In your app, import from 'kestrel-session' instead of '../../src/index.js'.
//
// Passport's cookie (connect.sid) stays valid for as long as express-session says,
// wherever it is copied to. A route is protected only if it also asks for the
// kestrel-session cookie, so every signed-in route below uses `signedIn`.

import express from 'express';
import session from 'express-session';
import passport from 'passport';
import { Strategy as LocalStrategy } from 'passport-local';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../src/index.js';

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

  const endPassportSession = (req, done) => req.session.destroy(done);

  /** Both sessions must be live, and must belong to the same sign-in. */
  const signedIn = [
    async (req, res, next) => {
      try {
        if (!req.isAuthenticated()) return res.status(401).json({ error: 'not_signed_in' });
        // Once kestrel-session ends a session, end Passport's one too.
        const bound = await kestrel.store.getSession(req.session.kestrelSid);
        if (!bound || bound.revoked) return endPassportSession(req, () => res.status(401).json({ error: 'revoked' }));
        next();
      } catch (e) {
        next(e);
      }
    },
    // An expired cookie is refused here, and the browser script then renews it.
    kestrel.requireSession,
    (req, res, next) => {
      const { sessionId, userId } = req.boundSession;
      if (sessionId !== req.session.kestrelSid || userId !== req.user.id) {
        return res.status(401).json({ error: 'session_mismatch' });
      }
      next();
    },
  ];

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

  app.get('/api/me', signedIn, (req, res) => res.json({ user: req.user.id }));

  // Not behind `signedIn`: signing out must work after the short cookie has expired.
  app.post('/logout', async (req, res, next) => {
    try {
      const bound = await kestrel.store.getSession(req.session.kestrelSid);
      if (bound && !bound.revoked) await kestrel.revoke(bound, 'logout');
      req.logout((err) => (err ? next(err) : endPassportSession(req, () => res.json({ ok: true }))));
    } catch (e) {
      next(e);
    }
  });

  app.get('/', (req, res) => res.sendFile(path.join(here, 'index.html')));

  return { app, kestrel };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { app, kestrel } = createApp();
  const port = process.env.PORT ?? 3000;
  app.listen(port, 'localhost', () => console.log(`Passport example on http://localhost:${port}`));
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
