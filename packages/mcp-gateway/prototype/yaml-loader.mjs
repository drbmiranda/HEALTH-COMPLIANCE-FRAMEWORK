import fs from 'node:fs/promises';
import path from 'node:path';

export async function loadPolicyBundle(options = {}) {
  const policiesDir =
    options.policiesDir ??
    path.resolve(process.cwd(), 'packages/mcp-gateway/src/policies');
  const policyPath = path.join(policiesDir, 'default-policy.yaml');
  const classificationsPath = path.join(
    policiesDir,
    'field-classifications.yaml',
  );

  const [policyRaw, classificationsRaw] = await Promise.all([
    fs.readFile(policyPath, 'utf8'),
    fs.readFile(classificationsPath, 'utf8'),
  ]);

  return {
    policyStore: parseYaml(policyRaw),
    fieldClassifications: parseYaml(classificationsRaw),
  };
}

export function parseYaml(input) {
  const lines = input
    .split('\n')
    .map((line) => line.replace(/\r$/, ''))
    .filter((line) => {
      const trimmed = line.trim();
      return trimmed !== '' && !trimmed.startsWith('#');
    });

  const root = {};
  const stack = [{ indent: -1, container: root }];

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const indent = countIndent(line);
    const trimmed = line.trim();

    while (stack.length > 1 && indent <= stack.at(-1).indent) {
      stack.pop();
    }

    const parent = stack.at(-1).container;

    if (trimmed.startsWith('- ')) {
      if (!Array.isArray(parent)) {
        throw new Error(`Invalid YAML list item: ${trimmed}`);
      }

      parent.push(parseScalar(trimmed.slice(2)));
      continue;
    }

    const separator = trimmed.indexOf(':');
    if (separator === -1) {
      throw new Error(`Invalid YAML line: ${trimmed}`);
    }

    const key = trimmed.slice(0, separator).trim();
    const rest = trimmed.slice(separator + 1).trim();

    if (rest !== '') {
      parent[key] = parseScalar(rest);
      continue;
    }

    const nextLine = lines[index + 1];
    if (!nextLine) {
      parent[key] = {};
      continue;
    }

    const nextTrimmed = nextLine.trim();
    const nextIndent = countIndent(nextLine);
    if (nextIndent <= indent) {
      parent[key] = {};
      continue;
    }

    const nextContainer = nextTrimmed.startsWith('- ') ? [] : {};
    parent[key] = nextContainer;
    stack.push({ indent, container: nextContainer });
  }

  return root;
}

function countIndent(line) {
  const match = line.match(/^ */);
  return match ? match[0].length : 0;
}

function parseScalar(value) {
  if (value === 'true') {
    return true;
  }

  if (value === 'false') {
    return false;
  }

  if (value === 'null') {
    return null;
  }

  if (/^-?\d+$/.test(value)) {
    return Number(value);
  }

  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    return value.slice(1, -1);
  }

  return value;
}
