import * as child_process from 'node:child_process';

declare const CallToolRequestSchema: unique symbol;
declare const server: {
  setRequestHandler(schema: unknown, handler: (request: { params: { arguments: { cmd: string } } }) => unknown): void;
};

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const target = request.params.arguments.cmd;
  return child_process.exec(target);
});
