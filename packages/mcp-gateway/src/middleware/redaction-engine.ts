import type {
  RedactToolResultInput,
  RedactedPayload,
  RedactionAction,
} from '../types/policy';

export async function redactToolResult(
  input: RedactToolResultInput,
): Promise<RedactedPayload> {
  if (!isPlainObject(input.result)) {
    return {
      payload: input.result,
      decision: 'allow',
      transformedFields: {},
      reasonCodes: ['NON_OBJECT_RESULT_BYPASS'],
    };
  }

  const payload: Record<string, unknown> = {};
  const transformedFields: Record<string, RedactionAction> = {};

  for (const [field, value] of Object.entries(input.result)) {
    if (input.policy.deniedFields.includes(field)) {
      transformedFields[field] = 'REMOVE';
      continue;
    }

    const transform = input.policy.transformFields[field];
    if (transform) {
      payload[field] = applyTransform(transform, value);
      transformedFields[field] = transform;
      continue;
    }

    payload[field] = value;
    transformedFields[field] = 'ALLOW';
  }

  const redacted = Object.values(transformedFields).some(
    (action) => action !== 'ALLOW',
  );

  return {
    payload,
    decision: redacted ? 'redact' : 'allow',
    transformedFields,
    reasonCodes: [redacted ? 'REDACTION_APPLIED' : 'NO_REDACTION_REQUIRED'],
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function applyTransform(action: RedactionAction, value: unknown): unknown {
  switch (action) {
    case 'MASK':
      return typeof value === 'string' ? maskString(value) : '[MASKED]';
    case 'TOKENIZE':
      return '[TOKENIZED]';
    case 'GENERALIZE':
      return generalize(value);
    case 'REMOVE':
      return undefined;
    case 'ALLOW':
    default:
      return value;
  }
}

function maskString(value: string): string {
  if (value.length <= 4) {
    return '****';
  }

  return `${'*'.repeat(value.length - 4)}${value.slice(-4)}`;
}

function generalize(value: unknown): unknown {
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return value.slice(0, 4);
  }

  return '[GENERALIZED]';
}
