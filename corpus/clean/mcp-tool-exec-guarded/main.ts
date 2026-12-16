import { execSync } from 'node:child_process';

declare const mcpServer: {
  tool(name: string, description: string, handler: (args: { action: string }) => unknown): void;
};

mcpServer.tool('safe_status', 'Run allowlisted command', async ({ action }) => {
  if (!['status', 'version'].includes(action)) throw new Error('disallowed');
  return execSync(`git ${action}`);
});
