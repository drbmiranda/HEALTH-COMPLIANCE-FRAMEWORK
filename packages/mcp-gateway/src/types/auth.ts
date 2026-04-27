export type PurposeOfUse =
  | 'treatment'
  | 'operations'
  | 'billing'
  | 'support'
  | 'compliance';

export type SourceApp =
  | 'main-platform'
  | 'clinician-portal'
  | 'internal-admin'
  | 'automation-worker';

export type ActorRole =
  | 'clinician'
  | 'care_coordinator'
  | 'school_staff'
  | 'guardian'
  | 'system_admin'
  | 'service_account';

export interface AccessContext {
  requestId: string;
  sessionId: string;
  actorId: string;
  actorRole: ActorRole;
  tenantId: string;
  sourceApp: SourceApp;
  purposeOfUse: PurposeOfUse;
  patientId?: string;
  encounterId?: string;
  ipAddress?: string;
  userAgent?: string;
}

export interface RawGatewayRequest {
  headers?: Record<string, string | string[] | undefined>;
  ipAddress?: string;
  userAgent?: string;
  sessionId?: string;
  requestId?: string;
  actor?: Partial<AccessContext>;
}
