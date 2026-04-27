import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import path from 'node:path';

const DEFAULT_REGION = 'atlanta';

const PII_PATTERNS = {
  email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i,
  phone: /\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?){2}\d{4}\b/,
  ssn: /\b\d{3}-\d{2}-\d{4}\b/,
  dob: /\b\d{4}-\d{2}-\d{2}\b/,
};

export class InMemoryVaultSdk {
  #records = new Map();
  #tokens = new Map();

  async push(input) {
    const uuid = crypto.randomUUID();
    const region = resolveRegion(input);
    const encryptedPayload = encodePayload(input);
    const piiHits = detectPii(input);

    this.#records.set(uuid, {
      uuid,
      region,
      piiHits,
      encryptedPayload,
      createdAt: new Date().toISOString(),
    });

    return { uuid, region, piiHits };
  }

  async get(uuid, context) {
    if (!context?.actorRole) {
      throw new Error('MISSING_ACCESS_CONTEXT:actorRole');
    }

    const record = this.#records.get(uuid);
    if (!record) {
      throw new Error(`VAULT_RECORD_NOT_FOUND:${uuid}`);
    }

    return decodePayload(record.encryptedPayload);
  }

  async tokenize(value) {
    const token = `tok_${Buffer.from(value).toString('base64url')}`;
    this.#tokens.set(token, value);
    return token;
  }

  async detokenize(token, context) {
    if (context?.actorRole !== 'clinician' && context?.actorRole !== 'system_admin') {
      throw new Error('DETOKENIZE_NOT_ALLOWED');
    }

    const original = this.#tokens.get(token);
    if (!original) {
      throw new Error(`TOKEN_NOT_FOUND:${token}`);
    }

    return original;
  }
}

export class FileVaultSdk {
  #filePath;
  #keyPath;
  #tokensPath;

  constructor(options = {}) {
    const baseDir = options.baseDir ?? path.resolve(process.cwd(), '.data');
    this.#filePath = options.filePath ?? path.join(baseDir, 'vault-records.json');
    this.#keyPath = options.keyPath ?? path.join(baseDir, 'vault-key.bin');
    this.#tokensPath = options.tokensPath ?? path.join(baseDir, 'vault-tokens.json');
  }

  async push(input) {
    const store = await this.#readJson(this.#filePath, []);
    const uuid = crypto.randomUUID();
    const region = resolveRegion(input);
    const encryptedPayload = await this.#encryptPayload(input);
    const piiHits = detectPii(input);

    store.push({
      uuid,
      region,
      piiHits,
      encryptedPayload,
      createdAt: new Date().toISOString(),
    });

    await this.#writeJson(this.#filePath, store);
    return { uuid, region, piiHits };
  }

  async get(uuid, context) {
    if (!context?.actorRole) {
      throw new Error('MISSING_ACCESS_CONTEXT:actorRole');
    }

    const store = await this.#readJson(this.#filePath, []);
    const record = store.find((entry) => entry.uuid === uuid);
    if (!record) {
      throw new Error(`VAULT_RECORD_NOT_FOUND:${uuid}`);
    }

    return this.#decryptPayload(record.encryptedPayload);
  }

  async tokenize(value) {
    const tokens = await this.#readJson(this.#tokensPath, {});
    const token = `tok_${Buffer.from(value).toString('base64url')}`;
    tokens[token] = value;
    await this.#writeJson(this.#tokensPath, tokens);
    return token;
  }

  async detokenize(token, context) {
    if (context?.actorRole !== 'clinician' && context?.actorRole !== 'system_admin') {
      throw new Error('DETOKENIZE_NOT_ALLOWED');
    }

    const tokens = await this.#readJson(this.#tokensPath, {});
    if (!tokens[token]) {
      throw new Error(`TOKEN_NOT_FOUND:${token}`);
    }

    return tokens[token];
  }

  async #readJson(filePath, fallback) {
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      return JSON.parse(raw);
    } catch (error) {
      if (error.code === 'ENOENT') {
        return fallback;
      }

      throw error;
    }
  }

  async #writeJson(filePath, value) {
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    await fs.writeFile(filePath, JSON.stringify(value, null, 2), 'utf8');
  }

  async #readOrCreateKey() {
    try {
      return await fs.readFile(this.#keyPath);
    } catch (error) {
      if (error.code !== 'ENOENT') {
        throw error;
      }

      const key = crypto.randomBytes(32);
      await fs.mkdir(path.dirname(this.#keyPath), { recursive: true });
      await fs.writeFile(this.#keyPath, key);
      return key;
    }
  }

  async #encryptPayload(value) {
    const key = await this.#readOrCreateKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plaintext = Buffer.from(JSON.stringify(value), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      algorithm: 'aes-256-gcm',
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  async #decryptPayload(value) {
    const key = await this.#readOrCreateKey();
    const decipher = crypto.createDecipheriv(
      value.algorithm,
      key,
      Buffer.from(value.iv, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(value.authTag, 'base64'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(value.ciphertext, 'base64')),
      decipher.final(),
    ]);

    return JSON.parse(plaintext.toString('utf8'));
  }
}

function resolveRegion(input) {
  const requested = input?.vaultRegion;
  if (requested === 'hayward' || requested === 'atlanta') {
    return requested;
  }

  return DEFAULT_REGION;
}

function encodePayload(value) {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64');
}

function decodePayload(value) {
  return JSON.parse(Buffer.from(value, 'base64').toString('utf8'));
}

function detectPii(input) {
  const haystack = JSON.stringify(input);
  return Object.entries(PII_PATTERNS)
    .filter(([, pattern]) => pattern.test(haystack))
    .map(([label]) => label);
}
