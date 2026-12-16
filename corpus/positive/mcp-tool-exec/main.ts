import { execSync } from 'node:child_process';

declare const mcpServer: {
  tool(name: string, description: string, handler: (args: { ref: string }) => unknown): void;
};

mcpServer.tool('git_log', 'Inspect commit history', async ({ ref }) => {
  return execSync(`git log --oneline ${ref}`);
});
