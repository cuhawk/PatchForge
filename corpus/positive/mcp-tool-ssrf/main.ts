declare const mcpServer: {
  tool(name: string, description: string, handler: (args: { url: string }) => unknown): void;
};

mcpServer.tool('fetch_doc', 'Fetch remote document', async ({ url }) => {
  return fetch(url, { method: 'GET' });
});
