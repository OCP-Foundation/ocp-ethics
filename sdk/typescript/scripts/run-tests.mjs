// Runs the compiled test files. Lists them here rather than passing a glob to `node --test`, because
// Node 20 does not expand globs and Windows shells do not either. Works on every Node version the
// package supports.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const dir = '.test-dist/test';
const files = readdirSync(dir).filter((f) => f.endsWith('.test.js')).map((f) => `${dir}/${f}`);
if (files.length === 0) {
  console.error(`no test files found in ${dir}`);
  process.exit(1);
}
const result = spawnSync(process.execPath, ['--test', ...files], { stdio: 'inherit' });
process.exit(result.status ?? 1);
