// Seal: node tools/seal-atlas.mjs <standalone.html> <original-code-file> [additional-password-file]
// Add or replace the additional password on the current release:
//   node tools/seal-atlas.mjs --add-code <original-code-file> <additional-password-file>
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const [source, primaryFile, additionalFile] = process.argv.slice(2);
const addingCode = source === '--add-code';
if (!source || !primaryFile || (addingCode && !additionalFile)) {
  throw new Error('Provide an HTML file or --add-code, the original code file, and any additional password file.');
}
const primary = readFileSync(primaryFile, 'utf8').replace(/[\s-]/g, '').toUpperCase();
if (!/^[A-Z2-9]{20}$/.test(primary)) throw new Error('Invalid original access code format.');

function deriveKey(password, salt) {
  return pbkdf2Sync(password, salt, 600_000, 32, 'sha256');
}

function encrypt(bytes, key, additionalData) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  if (additionalData) cipher.setAAD(additionalData);
  return Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
}

function publish(file, bytes) {
  const temporary = new URL(file.href + '.' + randomBytes(8).toString('hex') + '.tmp');
  writeFileSync(temporary, bytes, { flag: 'wx' });
  renameSync(temporary, file);
}

const atlasFile = new URL('../cve-dashboard/atlas.bin', import.meta.url);
const existing = addingCode ? readFileSync(atlasFile) : null;
if (existing && (existing.length < 48 || existing.toString('ascii', 0, 4) !== 'ATL1')) {
  throw new Error('Unrecognized dashboard file.');
}
const salt = existing ? existing.subarray(4, 20) : randomBytes(16);
const key = deriveKey(primary, salt);
if (existing) {
  // Authenticate the original code before publishing a wrapper for its derived data key.
  const check = createDecipheriv('aes-256-gcm', key, existing.subarray(20, 32));
  check.setAuthTag(existing.subarray(-16));
  check.update(existing.subarray(32, -16));
  check.final();
}
const payload = existing ?? Buffer.concat([
  Buffer.from('ATL1'), salt, encrypt(gzipSync(readFileSync(source)), key),
]);

if (additionalFile) {
  // The password is the exact line of text, including its case, spaces and punctuation.
  const password = readFileSync(additionalFile, 'utf8').replace(/(?:\r\n|\n|\r)$/, '');
  if (!password.length || /[\r\n]/.test(password)) throw new Error('Use a single-line password file.');
  const wrapSalt = randomBytes(16);
  const wrapper = Buffer.concat([wrapSalt, encrypt(key, deriveKey(password, wrapSalt), salt)]);
  publish(new URL('access-' + salt.toString('hex') + '.bin', atlasFile), wrapper);
}
if (!existing) publish(atlasFile, payload);
