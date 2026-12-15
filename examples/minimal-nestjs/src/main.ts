// The least you need to add kestrel-session to a NestJS app (Express adapter).
//   npm install && npm run start:minimal-nestjs  ->  http://localhost:3000
// In your app, import from 'kestrel-session' and serve the browser script from
// 'node_modules/kestrel-session/public'.
import 'reflect-metadata';
import {
  BadRequestException, Body, CanActivate, Controller, ExecutionContext, Get, HttpCode,
  HttpException, Injectable, Module, Post, Req, Res, UseGuards,
} from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { fileURLToPath } from 'node:url';
import { createKestrel } from '../../../src/index.js';

const file = (name: string) => fileURLToPath(new URL(name, import.meta.url));

export const kestrel = createKestrel();

/**
 * Run one of kestrel-session's Express middlewares as a Nest guard. A refusal
 * becomes an HttpException with the same status and body, which the browser
 * script relies on.
 */
function asGuard(middleware) {
  @Injectable()
  class KestrelGuard implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      const http = context.switchToHttp();
      const req = http.getRequest();
      const res = http.getResponse();
      return new Promise((resolve, reject) => {
        const capture = {
          set: (name: string, value: string) => res.set(name, value),
          status: (code: number) => ({ json: (body: object) => reject(new HttpException(body, code)) }),
        };
        middleware(req, capture, (err?: unknown) => (err ? reject(err) : resolve(true)));
      });
    }
  }
  return KestrelGuard;
}

export const SessionGuard = asGuard(kestrel.requireSession); // put this on your routes
const LoginRateLimit = asGuard(kestrel.rateLimit);

@Controller()
class AppController {
  @Post('login')
  @HttpCode(200)
  @UseGuards(LoginRateLimit)
  async login(@Body() body, @Req() req, @Res({ passthrough: true }) res) {
    // Replace this with your own login check. This one accepts any name.
    const user = String(body?.username ?? '').trim();
    if (!user) throw new BadRequestException({ error: 'username required' });
    await kestrel.startSession(req, res, user); // after your login succeeds
    return { ok: true };
  }

  @Get('api/me')
  @UseGuards(SessionGuard)
  me(@Req() req) {
    return { user: req.boundSession.userId };
  }

  @Get()
  page(@Res() res) {
    res.sendFile(file('../../minimal-express/index.html')); // the same page as minimal-express
  }
}

@Module({ controllers: [AppController] })
class AppModule {}

export async function createApp() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { logger: ['error', 'warn'] });
  // Register, renew and sign out. Add this before listen(), so that it runs
  // before Nest's own body parser.
  app.use('/kestrel', kestrel.router);
  app.useStaticAssets(file('../../../public')); // the browser script
  return app;
}

if (process.argv[1] === file('main.js')) {
  const app = await createApp();
  const port = process.env.PORT ?? 3000;
  await app.listen(port, 'localhost');
  console.log(`Open http://localhost:${port}`);
  setInterval(() => kestrel.sweep().catch(console.error), 60_000).unref();
}
