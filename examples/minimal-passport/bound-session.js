// What ties a kestrel-session to a Passport sign-in. Copy this file into your app.
//
// Passport's cookie (connect.sid) stays valid for as long as express-session says,
// wherever it is copied to. A route is protected only if it also asks for the
// kestrel-session cookie, so put `signedIn` on every signed-in route.
//
// Set req.session.kestrelSid to the id startSession gives back.

const endPassportSession = (req, done) => req.session.destroy(done);

/** Both sessions must be live, and must belong to the same sign-in. */
export const signedIn = (kestrel) => [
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

/** End both sessions. Not behind `signedIn`: it must work after the short cookie has expired. */
export const signOut = (kestrel) => async (req, res, next) => {
  try {
    const bound = await kestrel.store.getSession(req.session.kestrelSid);
    if (bound && !bound.revoked) await kestrel.revoke(bound, 'logout');
    req.logout((err) => (err ? next(err) : endPassportSession(req, () => res.json({ ok: true }))));
  } catch (e) {
    next(e);
  }
};
