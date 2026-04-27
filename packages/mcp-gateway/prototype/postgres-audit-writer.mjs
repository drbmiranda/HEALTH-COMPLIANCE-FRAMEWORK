import fs from 'node:fs/promises';
import path from 'node:path';

export class PostgresAuditWriter {
  constructor(client, options = {}) {
    this.client = client;
    this.fallbackQueuePath =
      options.fallbackQueuePath ??
      path.resolve(process.cwd(), '.data/audit-failover-queue.json');
  }

  async write(event) {
    const statement = buildInsertAccessEventStatement(event);

    try {
      await this.client.query(statement.sql, statement.params);
    } catch (error) {
      await enqueueAuditFailure(this.fallbackQueuePath, event, error);
      throw error;
    }
  }
}

export function buildInsertAccessEventStatement(event) {
  return {
    sql: `
      INSERT INTO audit_logs.access_events (
        timestamp,
        request_id,
        session_id,
        actor_id,
        actor_role,
        tenant_id,
        source_app,
        tool_name,
        resource_type,
        resource_id,
        action_type,
        purpose_of_use,
        decision,
        redacted_fields,
        reason_codes,
        ip_address,
        user_agent
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
        $11, $12, $13, $14::jsonb, $15::jsonb, $16, $17
      )
    `.trim(),
    params: [
      event.timestamp,
      event.requestId,
      event.sessionId,
      event.actorId,
      event.actorRole,
      event.tenantId,
      event.sourceApp,
      event.toolName,
      event.resourceType,
      event.resourceId ?? null,
      event.actionType,
      event.purposeOfUse,
      event.decision,
      JSON.stringify(event.redactedFields),
      JSON.stringify(event.reasonCodes),
      event.ipAddress ?? null,
      event.userAgent ?? null,
    ],
  };
}

export class MemoryPostgresClient {
  statements = [];

  async query(sql, params) {
    this.statements.push({ sql, params });
    return { rowCount: 1 };
  }
}

export class FailingPostgresClient {
  constructor(message = 'postgres unavailable') {
    this.message = message;
  }

  async query() {
    throw new Error(this.message);
  }
}

async function enqueueAuditFailure(queuePath, event, error) {
  const queue = await readQueue(queuePath);
  queue.push({
    failedAt: new Date().toISOString(),
    errorMessage: error instanceof Error ? error.message : String(error),
    event,
  });

  await fs.mkdir(path.dirname(queuePath), { recursive: true });
  await fs.writeFile(queuePath, JSON.stringify(queue, null, 2), 'utf8');
}

async function readQueue(queuePath) {
  try {
    const raw = await fs.readFile(queuePath, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    if (error.code === 'ENOENT') {
      return [];
    }

    throw error;
  }
}
