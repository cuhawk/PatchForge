declare const mcpServer: {
  tool(name: string, description: string, handler: (args: { url: string }) => unknown): void;
};

mcpServer.tool('safe_fetch', 'Fetch allowlisted endpoint', async ({ url }) => {
  if (!['https://api.example.test/health'].includes(url)) throw new Error('blocked');
  return fetch(url, { method: 'GET' });
});
