import type { AccessContext } from '../types/auth';
import type { AuditEvent } from '../types/audit';
import type {
  PolicyDecision,
  RedactedPayload,
  SecureToolSpec,
} from '../types/policy';
import type { InjectionGuardResult } from './injection-guard';

export interface AuditWriter {
  write(event: AuditEvent): Promise<void>;
}

export class ConsoleAuditWriter implements AuditWriter {
  async write(event: AuditEvent): Promise<void> {
    console.info(JSON.stringify(event));
  }
}

export async function writeAuditEvent(
  writer: AuditWriter,
  event: AuditEvent,
): Promise<void> {
  await writer.write(event);
}

export function buildBlockedAuditEvent(
  tool: SecureToolSpec,
  context: AccessContext,
  injection: InjectionGuardResult,
): AuditEvent {
  return {
    timestamp: new Date().toISOString(),
    requestId: context.requestId,
    sessionId: context.sessionId,
    actorId: context.actorId,
    actorRole: context.actorRole,
    tenantId: context.tenantId,
    sourceApp: context.sourceApp,
    toolName: tool.name,
    resourceType: tool.resourceType,
    actionType: 'INJECTION_BLOCKED',
    purposeOfUse: context.purposeOfUse,
    decision: 'block',
    redactedFields: [],
    reasonCodes: injection.reasonCodes,
    ipAddress: context.ipAddress,
    userAgent: context.userAgent,
  };
}

export function buildDeniedAuditEvent(
  tool: SecureToolSpec,
  context: AccessContext,
  policy: PolicyDecision,
): AuditEvent {
  return {
    timestamp: new Date().toISOString(),
    requestId: context.requestId,
    sessionId: context.sessionId,
    actorId: context.actorId,
    actorRole: context.actorRole,
    tenantId: context.tenantId,
    sourceApp: context.sourceApp,
    toolName: tool.name,
    resourceType: tool.resourceType,
    actionType: 'READ_DENIED',
    purposeOfUse: context.purposeOfUse,
    decision: 'deny',
    redactedFields: policy.redactedFields,
    reasonCodes: policy.reasonCodes,
    ipAddress: context.ipAddress,
    userAgent: context.userAgent,
  };
}

export function buildReadAuditEvent(
  tool: SecureToolSpec,
  context: AccessContext,
  redacted: RedactedPayload,
): AuditEvent {
  const actionType =
    redacted.decision === 'redact' ? 'READ_REDACTED' : 'READ_GRANTED';

  return {
    timestamp: new Date().toISOString(),
    requestId: context.requestId,
    sessionId: context.sessionId,
    actorId: context.actorId,
    actorRole: context.actorRole,
    tenantId: context.tenantId,
    sourceApp: context.sourceApp,
    toolName: tool.name,
    resourceType: tool.resourceType,
    actionType,
    purposeOfUse: context.purposeOfUse,
    decision: redacted.decision,
    redactedFields: Object.entries(redacted.transformedFields)
      .filter(([, action]) => action !== 'ALLOW')
      .map(([field]) => field),
    reasonCodes: redacted.reasonCodes,
    ipAddress: context.ipAddress,
    userAgent: context.userAgent,
  };
}
