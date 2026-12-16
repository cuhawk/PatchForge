import * as fs from 'node:fs/promises';

declare const server: {
  resource(name: string, template: string, handler: (uri: { href: string }, vars: { file: string }) => unknown): void;
};

server.resource('workspace-doc', 'file:///{file}', async (_uri, vars) => {
  return fs.readFile(vars.file, 'utf8');
});
