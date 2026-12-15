# Minimal Fastify example

kestrel-session in a Fastify 5 app. The library is written for Express, so this
uses two things:

- [`@fastify/express`](https://github.com/fastify/fastify-express) to serve its
  routes and browser script
- [kestrel-fastify.js](kestrel-fastify.js), a small file to copy into your app,
  so that Fastify routes can use `requireSession`

From the project root:

```bash
npm install
```

```bash
npm run start:minimal-fastify
```

Open <http://localhost:3000>. The page is the one from
[minimal-express](../minimal-express/index.html).

To add it to your app:

```bash
npm install @fastify/express express@4
```

- Put `{ preHandler: requireSession }` on every signed-in route. Do not guard
  routes with a path-based Express middleware instead: Fastify and Express can
  read a path differently.
- `onRisk` and extensions work as usual. Extension hooks receive only the parts
  of the request that `kestrel-fastify.js` passes on.
- Behind a proxy, set both Fastify's `trustProxy` and the `trust proxy` setting
  of the Express instance, or the two will see different addresses.
