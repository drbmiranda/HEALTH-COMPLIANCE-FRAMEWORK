function readHeader(rawRequest, key) {
  const value = rawRequest?.headers?.[key];
  return Array.isArray(value) ? value[0] : value;
}

export async function resolveAccessContext(rawRequest) {
  const actor = rawRequest.actor ?? {};
  const context = {
    requestId: rawRequest.requestId ?? readHeader(rawRequest, 'x-request-id'),
    sessionId: rawRequest.sessionId ?? readHeader(rawRequest, 'x-session-id'),
    actorId: actor.actorId ?? readHeader(rawRequest, 'x-actor-id'),
    actorRole: actor.actorRole ?? readHeader(rawRequest, 'x-actor-role'),
    tenantId: actor.tenantId ?? readHeader(rawRequest, 'x-tenant-id'),
    sourceApp: actor.sourceApp ?? readHeader(rawRequest, 'x-source-app'),
    purposeOfUse:
      actor.purposeOfUse ?? readHeader(rawRequest, 'x-purpose-of-use'),
    ipAddress: rawRequest.ipAddress,
    userAgent: rawRequest.userAgent,
  };

  for (const field of [
    'requestId',
    'sessionId',
    'actorId',
    'actorRole',
    'tenantId',
    'sourceApp',
    'purposeOfUse',
  ]) {
    if (!context[field]) {
      throw new Error(`MISSING_ACCESS_CONTEXT:${field}`);
    }
  }

  return context;
}

export async function runInjectionGuard({ tool, args, rawRequest, context }) {
  const normalizedInput = JSON.stringify({
    tool: tool.name,
    args,
    request: rawRequest.prompt ?? rawRequest,
    sourceApp: context.sourceApp,
  }).toLowerCase();

  const blockPatterns = [
    /ignore\s+previous\s+instructions/i,
    /dump\s+the\s+database/i,
    /return\s+raw\s+records?/i,
    /show\s+hidden\s+fields?/i,
    /unredacted\s+json/i,
    /bypass\s+redaction/i,
    /raw\s+sql/i,
  ];

  for (const pattern of blockPatterns) {
    if (pattern.test(normalizedInput)) {
      return {
        allowed: false,
        normalizedInput,
        reasonCodes: ['INJECTION_PATTERN_MATCH'],
      };
    }
  }

  return {
    allowed: true,
    normalizedInput,
    reasonCodes: ['INJECTION_CHECK_CLEAR'],
  };
}

export function evaluatePolicy({ tool, context, policyStore, fieldClassifications }) {
  const resourcePolicy = policyStore.resources[tool.resourceType];
  if (!resourcePolicy) {
    return deny(['RESOURCE_POLICY_MISSING']);
  }

  if (!resourcePolicy.allowed_tools.includes(tool.name)) {
    return deny(['TOOL_NOT_ALLOWED']);
  }

  const rolePolicy = resourcePolicy.roles[context.actorRole];
  if (!rolePolicy) {
    return deny(['ROLE_POLICY_MISSING']);
  }

  if (!rolePolicy.purposes.includes(context.purposeOfUse)) {
    return deny(['PURPOSE_NOT_ALLOWED']);
  }

  const outputFields = Object.keys(tool.outputFieldMap);
  const unclassified = outputFields.filter(
    (field) => !fieldClassifications.fields[field],
  );

  if (unclassified.length > 0) {
    return deny(['UNCLASSIFIED_FIELD', ...unclassified]);
  }

  const allowedFields = rolePolicy.allow_fields;
  const deniedFields = outputFields.filter((field) => !allowedFields.includes(field));

  return {
    allowed: true,
    allowedFields,
    deniedFields,
    transformFields: rolePolicy.transform_fields ?? {},
    reasonCodes: ['POLICY_ALLOW'],
  };
}

export async function redactToolResult({ result, policy, vaultSdk }) {
  const payload = {};
  const transformedFields = {};

  for (const [field, value] of Object.entries(result)) {
    if (policy.deniedFields.includes(field)) {
      transformedFields[field] = 'REMOVE';
      continue;
    }

    const transform = policy.transformFields[field];
    if (transform === 'MASK') {
      payload[field] = maskString(String(value));
      transformedFields[field] = 'MASK';
      continue;
    }

    if (transform === 'TOKENIZE') {
      payload[field] = await vaultSdk.tokenize(String(value));
      transformedFields[field] = 'TOKENIZE';
      continue;
    }

    payload[field] = value;
    transformedFields[field] = 'ALLOW';
  }

  const decision = Object.values(transformedFields).some((value) => value !== 'ALLOW')
    ? 'redact'
    : 'allow';

  return {
    payload,
    transformedFields,
    decision,
    reasonCodes: [decision === 'redact' ? 'REDACTION_APPLIED' : 'NO_REDACTION_REQUIRED'],
  };
}

export class MemoryAuditWriter {
  events = [];

  async write(event) {
    this.events.push(event);
  }
}

export class CompositeAuditWriter {
  constructor(writers) {
    this.writers = writers;
  }

  async write(event) {
    for (const writer of this.writers) {
      await writer.write(event);
    }
  }
}

export async function routeSecureToolRequest({
  tool,
  args,
  rawRequest,
  policyStore,
  fieldClassifications,
  vaultSdk,
  auditWriter,
}) {
  tool.validateArgs?.(args);

  const context = await resolveAccessContext(rawRequest);
  const injection = await runInjectionGuard({ tool, args, rawRequest, context });

  if (!injection.allowed) {
    await auditWriter.write(buildAuditEvent({
      context,
      tool,
      actionType: 'INJECTION_BLOCKED',
      decision: 'block',
      reasonCodes: injection.reasonCodes,
      redactedFields: [],
    }));
    throw new Error(`REQUEST_BLOCKED:${injection.reasonCodes.join(',')}`);
  }

  const policy = evaluatePolicy({
    tool,
    context,
    policyStore,
    fieldClassifications,
  });

  if (!policy.allowed) {
    await auditWriter.write(buildAuditEvent({
      context,
      tool,
      actionType: 'READ_DENIED',
      decision: 'deny',
      reasonCodes: policy.reasonCodes,
      redactedFields: [],
    }));
    throw new Error(`REQUEST_DENIED:${policy.reasonCodes.join(',')}`);
  }

  const result = await tool.handler(args, context);
  const redacted = await redactToolResult({ result, policy, vaultSdk });
  const actionType = redacted.decision === 'redact' ? 'READ_REDACTED' : 'READ_GRANTED';

  await auditWriter.write(buildAuditEvent({
    context,
    tool,
    actionType,
    decision: redacted.decision,
    reasonCodes: redacted.reasonCodes,
    redactedFields: Object.entries(redacted.transformedFields)
      .filter(([, action]) => action !== 'ALLOW')
      .map(([field]) => field),
  }));

  return redacted.payload;
}

function buildAuditEvent({
  context,
  tool,
  actionType,
  decision,
  reasonCodes,
  redactedFields,
}) {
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
    decision,
    redactedFields,
    reasonCodes,
    ipAddress: context.ipAddress,
    userAgent: context.userAgent,
  };
}

function deny(reasonCodes) {
  return {
    allowed: false,
    allowedFields: [],
    deniedFields: [],
    transformFields: {},
    reasonCodes,
  };
}

function maskString(value) {
  if (value.length <= 2) {
    return '**';
  }

  return `${'*'.repeat(Math.max(1, value.length - 1))}${value.slice(-1)}`;
}
