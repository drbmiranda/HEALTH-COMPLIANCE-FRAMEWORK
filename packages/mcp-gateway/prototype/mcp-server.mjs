import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { FileVaultSdk } from '../../vault-sdk/index.mjs';
import {
  CompositeAuditWriter,
  MemoryAuditWriter,
  routeSecureToolRequest,
} from './gateway.mjs';
import {
  PostgresAuditWriter,
  MemoryPostgresClient,
} from './postgres-audit-writer.mjs';
import { createGetPatientTool } from './tools/get-patient.mjs';
import { loadPolicyBundle } from './yaml-loader.mjs';

const baseDir = path.resolve(process.cwd(), '.data');
const vaultSdk = new FileVaultSdk({ baseDir });
const auditWriter = createDefaultAuditWriter(baseDir);
const getPatientTool = createGetPatientTool({ vaultSdk });
const tools = {
  'get-patient': getPatientTool,
};

const serverInfo = {
  name: 'healthstack-vault-mcp',
  version: '0.1.0',
};

if (isMainModule()) {
  const policyBundlePromise = loadPolicyBundle();
  const transport = createStdioJsonRpcTransport(async (message) => {
    const policyBundle = await policyBundlePromise;
    const response = await handleRpcMessage(message, {
      tools,
      policyStore: policyBundle.policyStore,
      fieldClassifications: policyBundle.fieldClassifications,
      vaultSdk,
      auditWriter,
    });

    if (response) {
      transport.send(response);
    }
  });

  transport.start();
}

export async function handleRpcMessage(message, deps) {
  if (!message || message.jsonrpc !== '2.0') {
    return buildError(message?.id ?? null, -32600, 'Invalid Request');
  }

  if (message.method === 'notifications/initialized') {
    return null;
  }

  if (message.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo,
        capabilities: {
          tools: {},
        },
      },
    };
  }

  if (message.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        tools: Object.values(deps.tools).map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: {
            type: 'object',
            properties: {
              uuid: {
                type: 'string',
                description: 'Vault UUID for the patient record.',
              },
            },
            required: ['uuid'],
          },
        })),
      },
    };
  }

  if (message.method === 'tools/call') {
    const toolName = message.params?.name;
    const tool = deps.tools[toolName];
    if (!tool) {
      return buildError(message.id, -32601, `Unknown tool: ${toolName}`);
    }

    try {
      const rawRequest = buildRawRequest(message);
      const content = await routeSecureToolRequest({
        tool,
        args: message.params?.arguments ?? {},
        rawRequest,
        policyStore: deps.policyStore,
        fieldClassifications: deps.fieldClassifications,
        vaultSdk: deps.vaultSdk,
        auditWriter: deps.auditWriter,
      });

      return {
        jsonrpc: '2.0',
        id: message.id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(content, null, 2),
            },
          ],
        },
      };
    } catch (error) {
      return buildError(message.id, -32001, error.message);
    }
  }

  return buildError(message.id, -32601, `Method not found: ${message.method}`);
}

function buildRawRequest(message) {
  const meta = message.params?._meta ?? {};
  const auth = meta.accessContext ?? {};

  return {
    requestId: auth.requestId ?? `rpc-${message.id ?? crypto.randomUUID()}`,
    sessionId: auth.sessionId ?? 'session-unknown',
    actor: {
      actorId: auth.actorId,
      actorRole: auth.actorRole,
      tenantId: auth.tenantId,
      sourceApp: auth.sourceApp,
      purposeOfUse: auth.purposeOfUse,
    },
    headers: meta.headers,
    prompt: meta.prompt,
    ipAddress: auth.ipAddress,
    userAgent: auth.userAgent,
  };
}

function buildError(id, code, errorMessage) {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message: errorMessage,
    },
  };
}

function createStdioJsonRpcTransport(onMessage) {
  let buffer = '';

  return {
    start() {
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', async (chunk) => {
        buffer += chunk;

        while (true) {
          const parsed = readFrame(buffer);
          if (!parsed) {
            break;
          }

          buffer = parsed.rest;
          let message;
          try {
            message = JSON.parse(parsed.body);
          } catch {
            this.send(buildError(null, -32700, 'Parse error'));
            continue;
          }

          await onMessage(message);
        }
      });
    },

    send(message) {
      const body = JSON.stringify(message);
      const header = `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n`;
      process.stdout.write(`${header}${body}`);
    },
  };
}

function readFrame(input) {
  const headerEnd = input.indexOf('\r\n\r\n');
  if (headerEnd === -1) {
    return null;
  }

  const header = input.slice(0, headerEnd);
  const match = header.match(/Content-Length:\s*(\d+)/i);
  if (!match) {
    return null;
  }

  const length = Number(match[1]);
  const bodyStart = headerEnd + 4;
  const bodyEnd = bodyStart + length;
  if (input.length < bodyEnd) {
    return null;
  }

  return {
    body: input.slice(bodyStart, bodyEnd),
    rest: input.slice(bodyEnd),
  };
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }

  return import.meta.url === pathToFileURL(process.argv[1]).href;
}

function createDefaultAuditWriter(baseDir) {
  const debugWriter = new MemoryAuditWriter();
  const auditMode = process.env.AUDIT_WRITER_MODE;

  if (auditMode !== 'postgres-memory') {
    return debugWriter;
  }

  const postgresClient = new MemoryPostgresClient();
  const postgresWriter = new PostgresAuditWriter(postgresClient, {
    fallbackQueuePath: path.join(baseDir, 'audit-failover-queue.json'),
  });

  return new CompositeAuditWriter([postgresWriter, debugWriter]);
}
