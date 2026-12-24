// Tauri externalBin requires the Rust target triple in the source filename.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const target = process.argv[2] || process.env.TAURI_ENV_TARGET_TRIPLE || 'x86_64-pc-windows-msvc';
if (!/^x86_64-pc-windows-(gnu|msvc)$/.test(target)) throw new Error('TunK requires Windows x64');
const dir = fileURLToPath(new URL('../src/binaries/', import.meta.url));
const dest = join(dir, `xray-${target}.exe`);
const digest = file => createHash('sha256').update(readFileSync(file)).digest('hex');
const binaryHash = 'ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb';
if (existsSync(dest) && digest(dest) === binaryHash) process.exit(0);
const temp = mkdtempSync(join(tmpdir(), 'tunk-xray-'));
try {
  const zip = join(temp, 'xray.zip');
  execFileSync('curl', ['-fsSL', '--proto', '=https', '-o', zip,
    'https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip']);
  if (digest(zip) !== '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d')
    throw new Error('Xray archive SHA-256 mismatch');
  execFileSync('tar', ['-xf', zip, '-C', temp, 'xray.exe']);
  const exe = join(temp, 'xray.exe');
  if (digest(exe) !== binaryHash) throw new Error('xray.exe SHA-256 mismatch');
  mkdirSync(dir, { recursive: true });
  copyFileSync(exe, dest);
} finally {
  rmSync(temp, { recursive: true, force: true });
}
