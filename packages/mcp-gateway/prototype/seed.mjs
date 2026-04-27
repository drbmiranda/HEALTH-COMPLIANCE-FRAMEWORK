import path from 'node:path';

import { FileVaultSdk } from '../../vault-sdk/index.mjs';
import { sampleRecord } from './sample-record.mjs';

const baseDir = path.resolve(process.cwd(), '.data');
const vaultSdk = new FileVaultSdk({ baseDir });
const seeded = await vaultSdk.push(sampleRecord);

console.log(JSON.stringify({
  message: 'Seeded sample patient record',
  baseDir,
  ...seeded,
}, null, 2));
