import type { AccessContext, RawGatewayRequest } from '../types/auth';

const REQUIRED_CONTEXT_FIELDS: Array<keyof AccessContext> = [
  'requestId',
  'sessionId',
  'actorId',
  'actorRole',
  'tenantId',
  'sourceApp',
  'purposeOfUse',
];

export async function resolveAccessContext(
  rawRequest: RawGatewayRequest,
): Promise<AccessContext> {
  const actor = rawRequest.actor ?? {};
  const context: Partial<AccessContext> = {
    requestId: rawRequest.requestId ?? readHeader(rawRequest, 'x-request-id'),
    sessionId: rawRequest.sessionId ?? readHeader(rawRequest, 'x-session-id'),
    actorId: actor.actorId ?? readHeader(rawRequest, 'x-actor-id'),
    actorRole: actor.actorRole ?? readHeader(rawRequest, 'x-actor-role'),
    tenantId: actor.tenantId ?? readHeader(rawRequest, 'x-tenant-id'),
    sourceApp: actor.sourceApp ?? readHeader(rawRequest, 'x-source-app'),
    purposeOfUse:
      actor.purposeOfUse ?? readHeader(rawRequest, 'x-purpose-of-use'),
    patientId: actor.patientId ?? readHeader(rawRequest, 'x-patient-id'),
    encounterId: actor.encounterId ?? readHeader(rawRequest, 'x-encounter-id'),
    ipAddress: rawRequest.ipAddress,
    userAgent: rawRequest.userAgent,
  };

  for (const field of REQUIRED_CONTEXT_FIELDS) {
    if (!context[field]) {
      throw new Error(`MISSING_ACCESS_CONTEXT:${field}`);
    }
  }

  return context as AccessContext;
}

function readHeader(
  rawRequest: RawGatewayRequest,
  key: string,
): string | undefined {
  const value = rawRequest.headers?.[key];
  return Array.isArray(value) ? value[0] : value;
}
