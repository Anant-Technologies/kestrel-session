# Minimal Express example

The least you need to add kestrel-session to an Express app. Read
[server.js](server.js) and [index.html](index.html): the numbered comments are
the four things the server does.

From the project root:

```bash
npm install
```

```bash
npm run start:minimal-express
```

Open <http://localhost:3000>, sign in with any name and call `/api/me`.

In your own app:

- Import from `kestrel-session`, and serve the browser script from
  `node_modules/kestrel-session/public`.
- Replace the login check with yours.
- Serve over HTTPS.
- Use a persistent store, and see "Before production" in the
  [main README](../../README.md#before-production).

To see what this protects against, run the [visual demo](../visual-demo/README.md).
