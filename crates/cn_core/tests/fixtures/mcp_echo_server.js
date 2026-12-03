#!/usr/bin/env node
// Minimal MCP stdio server for integration-testing the rmcp client.
// Newline-delimited JSON-RPC 2.0 on stdin/stdout. Implements just enough:
// initialize, notifications/initialized, tools/list, tools/call(echo).
const rl = require('readline').createInterface({ input: process.stdin });
function send(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }
rl.on('line', (line) => {
  line = line.trim();
  if (!line) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  const { id, method, params } = msg;
  if (method === 'initialize') {
    send({ jsonrpc: '2.0', id, result: {
      protocolVersion: (params && params.protocolVersion) || '2024-11-05',
      capabilities: { tools: {} },
      serverInfo: { name: 'echo-test', version: '0.0.1' },
    }});
  } else if (method === 'notifications/initialized') {
    // notification: no response
  } else if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: [
      { name: 'echo', description: 'Echo back the message', inputSchema: {
        type: 'object', properties: { message: { type: 'string' } }, required: ['message'] } },
    ] } });
  } else if (method === 'tools/call') {
    const text = (params && params.arguments && params.arguments.message) || '';
    send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'echo: ' + text }], isError: false } });
  } else if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found: ' + method } });
  }
});
