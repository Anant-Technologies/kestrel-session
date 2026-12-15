# Using kestrel-session with Passport

An app that already signs people in with [Passport](https://www.passportjs.org)
and `express-session`, with kestrel-session added. The code is in
[server.js](server.js).

```bash
npm install
```

```bash
npm run start:minimal-passport
```

Open <http://localhost:3000>. The example accepts any name and password.

## The one thing to get right

Passport's cookie (`connect.sid`) keeps working wherever it is copied to.
**kestrel-session protects only the routes that check it.** A signed-in route
left with just `req.isAuthenticated()` is as exposed as before.

## Steps

1. **Start a bound session after Passport's login succeeds**, and remember which
   one belongs to this Passport session:

   ```js
   app.post('/login', kestrel.rateLimit, passport.authenticate('local'), async (req, res, next) => {
     try {
       const bound = await kestrel.startSession(req, res, req.user.id);
       req.session.kestrelSid = bound.id;
       res.json({ ok: true });
     } catch (e) { next(e); }
   });
   ```

2. **Put one guard on every signed-in route.** Copy `signedIn` from
   [server.js](server.js). It requires both sessions, checks that they come from
   the same sign-in, and ends Passport's session once kestrel-session has ended
   its own.

3. **End both on sign-out**, as the `/logout` route does.

4. **In the browser**, call `kestrelClient.afterLogin({ response })` after
   sign-in, and use `kestrelClient.fetch` for your API calls so an expired cookie
   is renewed.

## Things to know

- Signing in has to be a `fetch` from the page. After a redirect, such as an
  OAuth or SAML callback or a plain form post, the browser script cannot read the
  headers it registers its key with. Pass `startSession(...).registration` to the
  page yourself, as `kestrelClient.afterLogin({ registration })`.
- Page requests that load HTML directly are not renewed by the browser script.
  Outside Chrome with DBSC, a protected page opened after the cookie has expired
  is refused, so guard your API calls and load data from the page.
- Use a persistent store for both `express-session` and kestrel-session in
  production.
- Serve over HTTPS, set `secureCookie: true`, and set `SESSION_SECRET`.
