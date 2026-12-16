import ts from 'typescript';

export interface McpRegistration {
  kind: 'tool' | 'resource';
  callbackIndex: number;
  taintedParams: number[];
  sourceLabel: string;
}

export const MCP_TOOL_SOURCE = 'MCP tool handler input';
export const MCP_RESOURCE_SOURCE = 'MCP resource handler input';

export function isMcpSource(message: string | undefined): boolean {
  return message === MCP_TOOL_SOURCE || message === MCP_RESOURCE_SOURCE;
}

function isMcpServerReceiver(receiver: ts.Expression, receiverName?: string): boolean {
  if (receiverName && /@modelcontextprotocol\/sdk|McpServer/i.test(receiverName)) return true;
  const text = receiver.getText();
  return /\b(?:mcp|mcpServer|server)\b/i.test(text);
}

export function detectMcpRegistration(
  node: ts.CallExpression,
  receiverName?: string,
): McpRegistration | undefined {
  if (!ts.isPropertyAccessExpression(node.expression) || node.arguments.length < 2) return undefined;
  const method = node.expression.name.text;
  const callbackIndex = node.arguments.length - 1;

  if (method === 'registerTool' && node.arguments.length >= 3) {
    return { kind: 'tool', callbackIndex, taintedParams: [0], sourceLabel: MCP_TOOL_SOURCE };
  }
  if (method === 'registerResource' && node.arguments.length >= 3) {
    return { kind: 'resource', callbackIndex, taintedParams: [0, 1], sourceLabel: MCP_RESOURCE_SOURCE };
  }
  if (method === 'setRequestHandler' && node.arguments.length >= 2) {
    const schemaText = node.arguments[0].getText();
    if (/CallToolRequestSchema\b/.test(schemaText)) {
      return { kind: 'tool', callbackIndex, taintedParams: [0], sourceLabel: MCP_TOOL_SOURCE };
    }
    if (/ReadResourceRequestSchema\b/.test(schemaText)) {
      return { kind: 'resource', callbackIndex, taintedParams: [0], sourceLabel: MCP_RESOURCE_SOURCE };
    }
    return undefined;
  }
  if (method === 'tool' && node.arguments.length >= 2 &&
      ts.isStringLiteralLike(node.arguments[0]) &&
      isMcpServerReceiver(node.expression.expression, receiverName)) {
    return { kind: 'tool', callbackIndex, taintedParams: [0], sourceLabel: MCP_TOOL_SOURCE };
  }
  if (method === 'resource' && node.arguments.length >= 3 &&
      ts.isStringLiteralLike(node.arguments[0]) &&
      isMcpServerReceiver(node.expression.expression, receiverName)) {
    return { kind: 'resource', callbackIndex, taintedParams: [0, 1], sourceLabel: MCP_RESOURCE_SOURCE };
  }
  return undefined;
}
