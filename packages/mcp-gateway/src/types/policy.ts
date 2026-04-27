import type { AccessContext } from './auth';

export type FieldClassification =
  | 'DIRECT_IDENTIFIER'
  | 'QUASI_IDENTIFIER'
  | 'CLINICAL'
  | 'FINANCIAL'
  | 'INTERNAL'
  | 'SAFE';

export type RedactionAction =
  | 'ALLOW'
  | 'REMOVE'
  | 'MASK'
  | 'TOKENIZE'
  | 'GENERALIZE';

export interface RolePolicy {
  purposes: string[];
  allow_fields: string[];
  redact_fields?: string[];
  transform_fields?: Record<string, RedactionAction>;
}

export interface ResourcePolicy {
  default: 'deny' | 'allow';
  allowed_tools: string[];
  roles: Partial<Record<AccessContext['actorRole'], RolePolicy>>;
}

export interface GatewayPolicyDocument {
  resources: Record<string, ResourcePolicy>;
}

export interface FieldClassificationDocument {
  fields: Record<string, FieldClassification>;
}

export interface PolicyDecision {
  allowed: boolean;
  toolAllowed: boolean;
  resourceAllowed: boolean;
  allowedFields: string[];
  deniedFields: string[];
  redactedFields: string[];
  transformFields: Record<string, RedactionAction>;
  reasonCodes: string[];
}

export interface EvaluatePolicyInput<TArgs = unknown> {
  tool: SecureToolSpec<TArgs>;
  args: TArgs;
  context: AccessContext;
}

export interface SecureToolSpec<TArgs = unknown> {
  name: string;
  resourceType: string;
  description: string;
  inputSchema?: unknown;
  outputFieldMap: Record<string, string>;
  supportsRedaction: true;
  validateArgs?: (args: TArgs) => void;
  handler: (args: TArgs, context: AccessContext) => Promise<unknown>;
}

export interface RedactToolResultInput {
  result: unknown;
  tool: SecureToolSpec;
  context: AccessContext;
  policy: PolicyDecision;
}

export interface RedactedPayload {
  payload: unknown;
  decision: 'allow' | 'redact' | 'deny';
  transformedFields: Record<string, RedactionAction>;
  reasonCodes: string[];
}
