// Lets Fastify routes use kestrel-session, which is written for Express. Copy
// this file into your app. It gives the library the few parts of Express's
// request and response that it uses.

const asExpressRequest = (request) => ({
  headers: request.headers,
  ip: request.ip,
  method: request.method,
  originalUrl: request.url,
  body: request.body,
  get: (name) => request.headers[name.toLowerCase()],
});

const asExpressResponse = (reply, send = () => {}) => ({
  set: (name, value) => reply.header(name, value),
  append: (name, value) => reply.header(name, value), // Fastify keeps every Set-Cookie
  status: (code) => ({ json: (body) => { reply.code(code).send(body); send(); } }),
});

/** Run one of kestrel-session's middlewares (requireSession, requireProof, rateLimit). */
export const asPreHandler = (middleware) => async (request, reply) => {
  const req = asExpressRequest(request);
  let refused = false;
  await new Promise((resolve, reject) => {
    const res = asExpressResponse(reply, () => { refused = true; resolve(); });
    middleware(req, res, (err) => (err ? reject(err) : resolve()));
  });
  if (refused) return reply; // tells Fastify the answer has been sent
  request.boundSession = req.boundSession;
};

export const startSession = (kestrel, request, reply, userId) =>
  kestrel.startSession(asExpressRequest(request), asExpressResponse(reply), userId);
