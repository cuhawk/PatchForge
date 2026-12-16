import * as fs from 'node:fs';
import * as path from 'node:path';

declare const server: {
  resource(name: string, template: string, handler: (uri: { href: string }, vars: { file: string }) => unknown): void;
};

server.resource('safe-doc', 'file:///{file}', async (_uri, vars) => {
  const base = '/workspace';
  const resolved = path.resolve(base, vars.file);
  if (!resolved.startsWith(base + path.sep)) throw new Error('outside workspace');
  return fs.readFileSync(resolved, 'utf8');
});
