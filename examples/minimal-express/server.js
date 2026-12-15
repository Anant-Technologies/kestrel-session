// The least you need to add kestrel-session to an Express app.
//   npm install && npm run start:minimal-express  ->  http://localhost:3000
// In your app, import from 'kestrel-session' and serve the browser script from
// 'node_modules/kestrel-session/public'.
import express from 'express';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../src/index.js';

const file = (name) => fileURLToPath(new URL(name, import.meta.url));

export const kestrel = createKestrel();
export const app = express();

app.use('/kestrel', kestrel.router);                    // 1. register, renew and sign out
app.use(express.static(file('../../public')));          // 2. the browser script

app.post('/login', kestrel.rateLimit, express.json(), async (req, res, next) => {
  // Replace this with your own login check. This one accepts any name.
  const user = String(req.body?.username ?? '').trim();
  if (!user) return res.status(400).json({ error: 'username required' });
  try {
    await kestrel.startSession(req, res, user);         // 3. after your login succeeds
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

app.get('/api/me', kestrel.requireSession, (req, res) => { // 4. protect your routes
  res.json({ user: req.boundSession.userId });
});

app.get('/', (req, res) => res.sendFile(file('index.html')));

if (process.argv[1] === file('server.js')) {
  const port = process.env.PORT ?? 3000;
  app.listen(port, 'localhost', () => console.log(`Open http://localhost:${port}`));
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
