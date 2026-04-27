import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  buildInsertAccessEventStatement,
  FailingPostgresClient,
  MemoryPostgresClient,
  PostgresAuditWriter,
} from './postgres-audit-writer.mjs';

function buildAuditEvent() {
  return {
    timestamp: '2026-04-27T00:00:00.000Z',
    requestId: 'req-1',
    sessionId: 'sess-1',
    actorId: 'actor-1',
    actorRole: 'clinician',
    tenantId: 'tenant-1',
    sourceApp: 'clinician-portal',
    toolName: 'get-patient',
    resourceType: 'patient_record',
    resourceId: 'vault-uuid-1',
    actionType: 'READ_GRANTED',
    purposeOfUse: 'treatment',
    decision: 'allow',
    redactedFields: [],
    reasonCodes: ['NO_REDACTION_REQUIRED'],
    ipAddress: '127.0.0.1',
    userAgent: 'node-test',
  };
}

test('postgres audit writer builds the expected insert statement', async () => {
  const event = buildAuditEvent();
  const statement = buildInsertAccessEventStatement(event);

  assert.match(statement.sql, /INSERT INTO audit_logs\.access_events/);
  assert.equal(statement.params[1], 'req-1');
  assert.equal(statement.params[13], '[]');
  assert.equal(statement.params[14], '["NO_REDACTION_REQUIRED"]');
});

test('postgres audit writer sends one insert to the client', async () => {
  const client = new MemoryPostgresClient();
  const writer = new PostgresAuditWriter(client);

  await writer.write(buildAuditEvent());

  assert.equal(client.statements.length, 1);
  assert.match(client.statements[0].sql, /purpose_of_use/);
});

test('postgres audit writer queues failures to disk', async () => {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'audit-fallback-'));
  const queuePath = path.join(tempDir, 'audit-failover-queue.json');
  const writer = new PostgresAuditWriter(
    new FailingPostgresClient('db down'),
    { fallbackQueuePath: queuePath },
  );

  await assert.rejects(writer.write(buildAuditEvent()), /db down/);

  const queue = JSON.parse(await fs.readFile(queuePath, 'utf8'));
  assert.equal(queue.length, 1);
  assert.equal(queue[0].errorMessage, 'db down');
  assert.equal(queue[0].event.requestId, 'req-1');
});
