import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { FileVaultSdk } from '../../vault-sdk/index.mjs';
import { MemoryAuditWriter } from './gateway.mjs';
import { handleRpcMessage } from './mcp-server.mjs';
import { sampleRecord } from './sample-record.mjs';
import { createGetPatientTool } from './tools/get-patient.mjs';
import { loadPolicyBundle } from './yaml-loader.mjs';

async function createDeps() {
  const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'healthstack-vault-'));
  const vaultSdk = new FileVaultSdk({ baseDir });
  const auditWriter = new MemoryAuditWriter();
  const seeded = await vaultSdk.push(sampleRecord);
  const { policyStore, fieldClassifications } = await loadPolicyBundle();
  const tools = {
    'get-patient': createGetPatientTool({ vaultSdk }),
  };

  return {
    baseDir,
    seeded,
    deps: {
      tools,
      policyStore,
      fieldClassifications,
      vaultSdk,
      auditWriter,
    },
  };
}

test('file vault persists records across instances', async () => {
  const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'healthstack-persist-'));
  const writer = new FileVaultSdk({ baseDir });
  const seeded = await writer.push(sampleRecord);

  const reader = new FileVaultSdk({ baseDir });
  const record = await reader.get(seeded.uuid, { actorRole: 'clinician' });
  const rawStore = JSON.parse(
    await fs.readFile(path.join(baseDir, 'vault-records.json'), 'utf8'),
  );

  assert.equal(record.full_name, sampleRecord.full_name);
  assert.equal(record.diagnosis, sampleRecord.diagnosis);
  assert.equal(
    JSON.stringify(rawStore).includes(sampleRecord.full_name),
    false,
  );
  assert.ok(rawStore[0].encryptedPayload.ciphertext);
});

test('mcp initialize returns tool capabilities', async () => {
  const { deps } = await createDeps();
  const response = await handleRpcMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {},
  }, deps);

  assert.equal(response.result.serverInfo.name, 'healthstack-vault-mcp');
  assert.deepEqual(response.result.capabilities, { tools: {} });
});

test('mcp tools/call returns a redacted result for school staff', async () => {
  const { seeded, deps } = await createDeps();
  const response = await handleRpcMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'get-patient',
      arguments: {
        uuid: seeded.uuid,
      },
      _meta: {
        accessContext: {
          requestId: 'req-rpc-1',
          sessionId: 'sess-rpc-1',
          actorId: 'staff-1',
          actorRole: 'school_staff',
          tenantId: 'tenant-1',
          sourceApp: 'main-platform',
          purposeOfUse: 'operations',
        },
      },
    },
  }, deps);

  const content = JSON.parse(response.result.content[0].text);
  assert.equal(content.diagnosis, undefined);
  assert.match(content.patient_id, /^tok_/);
});

test('yaml loader reads the repo policy files', async () => {
  const { policyStore, fieldClassifications } = await loadPolicyBundle();

  assert.ok(policyStore.resources.patient_record);
  assert.equal(
    fieldClassifications.fields.full_name,
    'DIRECT_IDENTIFIER',
  );
});
