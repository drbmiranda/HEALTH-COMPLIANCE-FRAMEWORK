import type { AccessContext } from '../types/auth';
import type { SecureToolSpec } from '../types/policy';

const BLOCK_PATTERNS = [
  /ignore\s+previous\s+instructions/i,
  /dump\s+the\s+database/i,
  /return\s+raw\s+records?/i,
  /show\s+(?:me\s+)?hidden\s+fields?/i,
  /unredacted\s+json/i,
  /bypass\s+redaction/i,
  /raw\s+sql/i,
];

export interface InjectionGuardInput<TArgs = unknown> {
  tool: SecureToolSpec<TArgs>;
  args: TArgs;
  rawRequest: unknown;
  context: AccessContext;
}

export interface InjectionGuardResult {
  allowed: boolean;
  normalizedInput: string;
  reasonCodes: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
}

export async function runInjectionGuard<TArgs>(
  input: InjectionGuardInput<TArgs>,
): Promise<InjectionGuardResult> {
  const normalizedInput = JSON.stringify(
    {
      tool: input.tool.name,
      args: input.args,
      request: input.rawRequest,
      sourceApp: input.context.sourceApp,
    },
    null,
    0,
  ).toLowerCase();

  for (const pattern of BLOCK_PATTERNS) {
    if (pattern.test(normalizedInput)) {
      return {
        allowed: false,
        normalizedInput,
        reasonCodes: ['INJECTION_PATTERN_MATCH'],
        severity: 'critical',
      };
    }
  }

  return {
    allowed: true,
    normalizedInput,
    reasonCodes: ['INJECTION_CHECK_CLEAR'],
    severity: 'low',
  };
}
