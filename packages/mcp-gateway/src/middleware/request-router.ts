import { resolveAccessContext } from './auth-context';
import {
  buildBlockedAuditEvent,
  buildDeniedAuditEvent,
  buildReadAuditEvent,
  type AuditWriter,
  writeAuditEvent,
} from './audit-writer';
import {
  runInjectionGuard,
  type InjectionGuardInput,
} from './injection-guard';
import { redactToolResult } from './redaction-engine';
import type {
  EvaluatePolicyInput,
  PolicyDecision,
  SecureToolSpec,
} from '../types/policy';
import type { RawGatewayRequest } from '../types/auth';

export interface PolicyEvaluator {
  evaluatePolicy<TArgs>(input: EvaluatePolicyInput<TArgs>): PolicyDecision;
}

export interface SecureRequestRouterDeps {
  policyEngine: PolicyEvaluator;
  auditWriter: AuditWriter;
}

export async function routeSecureToolRequest<TArgs>(
  tool: SecureToolSpec<TArgs>,
  args: TArgs,
  rawRequest: RawGatewayRequest,
  deps: SecureRequestRouterDeps,
): Promise<unknown> {
  tool.validateArgs?.(args);

  const context = await resolveAccessContext(rawRequest);
  const injectionInput: InjectionGuardInput<TArgs> = {
    tool,
    args,
    rawRequest,
    context,
  };
  const injection = await runInjectionGuard(injectionInput);

  if (!injection.allowed) {
    await writeAuditEvent(
      deps.auditWriter,
      buildBlockedAuditEvent(tool, context, injection),
    );
    throw new Error(`REQUEST_BLOCKED:${injection.reasonCodes.join(',')}`);
  }

  const policy = deps.policyEngine.evaluatePolicy({ tool, args, context });
  if (!policy.allowed) {
    await writeAuditEvent(
      deps.auditWriter,
      buildDeniedAuditEvent(tool, context, policy),
    );
    throw new Error(`REQUEST_DENIED:${policy.reasonCodes.join(',')}`);
  }

  const result = await tool.handler(args, context);
  const redacted = await redactToolResult({
    result,
    tool,
    context,
    policy,
  });

  await writeAuditEvent(
    deps.auditWriter,
    buildReadAuditEvent(tool, context, redacted),
  );

  return redacted.payload;
}
