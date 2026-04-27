import type {
  EvaluatePolicyInput,
  FieldClassificationDocument,
  GatewayPolicyDocument,
  PolicyDecision,
  RedactionAction,
} from '../types/policy';

export function createPolicyEngine(
  policyStore: GatewayPolicyDocument,
  classifications: FieldClassificationDocument,
) {
  return {
    evaluatePolicy<TArgs>(input: EvaluatePolicyInput<TArgs>): PolicyDecision {
      const { tool, context } = input;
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
        (field) => !classifications.fields[field],
      );

      if (unclassified.length > 0) {
        return deny(['UNCLASSIFIED_FIELD', ...unclassified]);
      }

      const allowedFields = rolePolicy.allow_fields ?? [];
      const deniedFields = outputFields.filter(
        (field) => !allowedFields.includes(field),
      );
      const redactedFields = rolePolicy.redact_fields ?? [];
      const transformFields: Record<string, RedactionAction> =
        rolePolicy.transform_fields ?? {};

      return {
        allowed: true,
        toolAllowed: true,
        resourceAllowed: true,
        allowedFields,
        deniedFields,
        redactedFields,
        transformFields,
        reasonCodes: ['POLICY_ALLOW'],
      };
    },
  };
}

function deny(reasonCodes: string[]): PolicyDecision {
  return {
    allowed: false,
    toolAllowed: false,
    resourceAllowed: false,
    allowedFields: [],
    deniedFields: [],
    redactedFields: [],
    transformFields: {},
    reasonCodes,
  };
}
