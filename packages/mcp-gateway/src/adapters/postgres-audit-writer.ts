import { promises as fs } from 'node:fs';
import path from 'node:path';

import type { AuditEvent } from '../types/audit';
import type { AuditWriter } from '../middleware/audit-writer';

export interface PostgresQueryResult {
  rowCount?: number;
}

export interface PostgresClientLike {
  query(sql: string, params: unknown[]): Promise<PostgresQueryResult>;
}

export interface PostgresAuditWriterOptions {
  fallbackQueuePath?: string;
}

export class PostgresAuditWriter implements AuditWriter {
  private readonly client: PostgresClientLike;
  private readonly fallbackQueuePath: string;

  constructor(
    client: PostgresClientLike,
    options: PostgresAuditWriterOptions = {},
  ) {
    this.client = client;
    this.fallbackQueuePath =
      options.fallbackQueuePath ??
      path.resolve(process.cwd(), '.data/audit-failover-queue.json');
  }

  async write(event: AuditEvent): Promise<void> {
    const statement = buildInsertAccessEventStatement(event);

    try {
      await this.client.query(statement.sql, statement.params);
    } catch (error) {
      await enqueueAuditFailure(this.fallbackQueuePath, event, error);
      throw error;
    }
  }
}

export interface SqlStatement {
  sql: string;
  params: unknown[];
}

export function buildInsertAccessEventStatement(
  event: AuditEvent,
): SqlStatement {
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

export async function enqueueAuditFailure(
  queuePath: string,
  event: AuditEvent,
  error: unknown,
): Promise<void> {
  const existing = await readQueue(queuePath);
  existing.push({
    failedAt: new Date().toISOString(),
    errorMessage: error instanceof Error ? error.message : String(error),
    event,
  });

  await fs.mkdir(path.dirname(queuePath), { recursive: true });
  await fs.writeFile(queuePath, JSON.stringify(existing, null, 2), 'utf8');
}

async function readQueue(queuePath: string): Promise<unknown[]> {
  try {
    const raw = await fs.readFile(queuePath, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return [];
    }

    throw error;
  }
}
