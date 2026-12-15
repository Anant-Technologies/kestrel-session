# Minimal NestJS example

kestrel-session in a NestJS app on the default Express adapter. Tested with
NestJS 12. The code is in [src/main.ts](src/main.ts).

From the project root:

```bash
npm install
```

```bash
npm run start:minimal-nestjs
```

Open <http://localhost:3000>. The page is the one from
[minimal-express](../minimal-express/index.html).

To add it to your app:

- Mount `kestrel.router` at `/kestrel` in `main.ts`, before `listen()`.
- Call `kestrel.startSession(req, res, userId)` after your login succeeds, with
  `@Res({ passthrough: true })`.
- Put `@UseGuards(SessionGuard)` on every signed-in route. Copy `asGuard`.
- The library has no TypeScript types yet, so this example turns off
  `noImplicitAny`.
