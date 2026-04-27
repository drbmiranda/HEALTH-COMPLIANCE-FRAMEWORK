import { InMemoryVaultSdk } from '../../vault-sdk/index.mjs';
import {
  MemoryAuditWriter,
  routeSecureToolRequest,
} from './gateway.mjs';
import { sampleRecord } from './sample-record.mjs';
import { createGetPatientTool } from './tools/get-patient.mjs';
import { loadPolicyBundle } from './yaml-loader.mjs';

const vaultSdk = new InMemoryVaultSdk();
const auditWriter = new MemoryAuditWriter();
const getPatientTool = createGetPatientTool({ vaultSdk });
const { policyStore, fieldClassifications } = await loadPolicyBundle();

const seeded = await vaultSdk.push(sampleRecord);

const clinicianRequest = {
  requestId: 'req-clinician-1',
  sessionId: 'sess-clinician-1',
  actor: {
    actorId: 'user-1',
    actorRole: 'clinician',
    tenantId: 'tenant-1',
    sourceApp: 'clinician-portal',
    purposeOfUse: 'treatment',
  },
};

const schoolStaffRequest = {
  requestId: 'req-staff-1',
  sessionId: 'sess-staff-1',
  actor: {
    actorId: 'user-2',
    actorRole: 'school_staff',
    tenantId: 'tenant-1',
    sourceApp: 'main-platform',
    purposeOfUse: 'operations',
  },
};

const clinicianView = await routeSecureToolRequest({
  tool: getPatientTool,
  args: { uuid: seeded.uuid },
  rawRequest: clinicianRequest,
  policyStore,
  fieldClassifications,
  vaultSdk,
  auditWriter,
});

const schoolStaffView = await routeSecureToolRequest({
  tool: getPatientTool,
  args: { uuid: seeded.uuid },
  rawRequest: schoolStaffRequest,
  policyStore,
  fieldClassifications,
  vaultSdk,
  auditWriter,
});

console.log('Clinician view');
console.log(JSON.stringify(clinicianView, null, 2));
console.log('');
console.log('School staff view');
console.log(JSON.stringify(schoolStaffView, null, 2));
console.log('');
console.log('Audit events');
console.log(JSON.stringify(auditWriter.events, null, 2));
