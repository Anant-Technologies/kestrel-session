// The NestJS example (examples/minimal-nestjs): compiled, then driven over HTTP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { exerciseSession } from './helpers/exercise-session.js';

const at = (path) => fileURLToPath(new URL(path, import.meta.url));

test('the NestJS example registers, protects, renews and signs out', async (t) => {
  execFileSync(process.execPath, [at('../node_modules/typescript/bin/tsc'), '-p', at('../examples/minimal-nestjs')], { stdio: 'inherit' });
  const { createApp, kestrel } = await import('../examples/minimal-nestjs/dist/main.js');
  const app = await createApp();
  await app.listen(0, '127.0.0.1');
  t.after(() => app.close());
  await exerciseSession(await app.getUrl(), kestrel);
});
