export type AuditActionType =
  | 'READ_GRANTED'
  | 'READ_REDACTED'
  | 'READ_DENIED'
  | 'INJECTION_BLOCKED'
  | 'POLICY_ERROR';

export interface AuditEvent {
  timestamp: string;
  requestId: string;
  sessionId: string;
  actorId: string;
  actorRole: string;
  tenantId: string;
  sourceApp: string;
  toolName: string;
  resourceType: string;
  resourceId?: string;
  actionType: AuditActionType;
  purposeOfUse: string;
  decision: 'allow' | 'redact' | 'deny' | 'block';
  redactedFields: string[];
  reasonCodes: string[];
  ipAddress?: string;
  userAgent?: string;
}
