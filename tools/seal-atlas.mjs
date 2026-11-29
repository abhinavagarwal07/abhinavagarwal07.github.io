// Usage: node tools/seal-atlas.mjs <standalone atlas.html> <private access-code file>
// The input and code stay outside the site repository. Only the ciphertext is published.
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const [htmlFile, codeFile] = process.argv.slice(2);
if (!htmlFile || !codeFile) throw new Error('Provide the standalone HTML and private code file.');
const code = readFileSync(codeFile, 'utf8').trim().replace(/[\s-]/g, '').toUpperCase();
if (!/^[A-Z2-9]{20}$/.test(code)) throw new Error('Use a randomly generated 20-character access code.');
const salt = randomBytes(16);
const nonce = randomBytes(12);
const key = pbkdf2Sync(code, salt, 600_000, 32, 'sha256');
const cipher = createCipheriv('aes-256-gcm', key, nonce);
const compressed = gzipSync(readFileSync(htmlFile));
const payload = Buffer.concat([
  Buffer.from('ATL1'), salt, nonce, cipher.update(compressed), cipher.final(), cipher.getAuthTag(),
]);
const temporary = new URL('../cve-dashboard/atlas.bin.tmp', import.meta.url);
writeFileSync(temporary, payload, { flag: 'wx' });
renameSync(temporary, new URL('../cve-dashboard/atlas.bin', import.meta.url));
