import * as fs from 'node:fs';

declare const mcpServer: {
  registerTool(name: string, config: { title: string }, handler: (args: { filePath: string }) => unknown): void;
};

mcpServer.registerTool('read_report', { title: 'Read Report' }, async ({ filePath }) => {
  return fs.readFileSync(filePath, 'utf8');
});
