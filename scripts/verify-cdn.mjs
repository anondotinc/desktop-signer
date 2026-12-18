#!/usr/bin/env node
// Read the public URLs without credentials. A preflight 404 describes the
// public response only. The publisher still checks R2 before every write.
import { createHash } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { publish } from './publish-release.mjs';

const BASE = 'https://downloads.anon.inc/desktop-signer/';
const ROOT = fileURLToPath(new URL('../', import.meta.url));
const USAGE = 'node scripts/verify-cdn.mjs vX.Y.Z [--commit SHA] [--dir PATH] [--preflight]\n' +
  'Use --dir target/notarized-releases/vX.Y.Z to check the signed release.';
const invalid = () => { throw new Error('Invalid release check'); };

function options(args) {
  const { values, positionals, tokens } = parseArgs({
    args, allowPositionals: true, tokens: true,
    options: { dir: { type: 'string' }, commit: { type: 'string' }, preflight: { type: 'boolean' } },
  });
  const [tag] = positionals;
  const names = tokens.filter(t => t.kind === 'option').map(t => t.name);
  if (names.length !== new Set(names).size || positionals.length !== 1 ||
      !/^v(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/.test(tag) || values.dir === '') invalid();
  const dir = values.dir ? resolve(values.dir) : join(ROOT, 'target', 'releases', tag);
  return { dir, tag, commit: values.commit?.toLowerCase(), preflight: values.preflight === true };
}

async function inspect(url, file, preflight, request, timeoutMs) {
  const signal = AbortSignal.timeout(timeoutMs);
  let response;
  try {
    response = await request(url, {
      method: 'GET', redirect: 'error', credentials: 'omit', referrerPolicy: 'no-referrer',
      cache: 'no-store', headers: { 'accept-encoding': 'identity' }, signal,
    });
    signal.throwIfAborted();
    // Check even a 404 against the exact URL before counting it as vacant.
    if (response.redirected !== false || response.url !== url) return { status: 'error', reason: 'Unexpected URL or redirect' };
    if (response.status === 404) return { status: preflight ? 'vacant' : 'missing', http: 404 };
    if (response.status !== 200 || !response.body) {
      return { status: 'error', reason: 'Expected HTTP 200 with a body', http: response.status };
    }
    const encoding = response.headers.get('content-encoding');
    const length = response.headers.get('content-length');
    if ((encoding !== null && encoding.toLowerCase() !== 'identity') || response.headers.has('content-range')) {
      return { status: 'error', reason: 'Encoded or partial response' };
    }
    if (length !== null && (!/^\d+$/.test(length) || Number(length) !== file.size)) {
      return { status: 'conflict', reason: 'Unexpected Content-Length' };
    }
    let bytes = 0;
    const hash = createHash('sha256');
    for await (const chunk of response.body) {
      signal.throwIfAborted();
      bytes += chunk.byteLength;
      if (bytes > file.size) return { status: 'conflict', reason: 'Oversized body' };
      hash.update(chunk);
    }
    signal.throwIfAborted();
    if (bytes !== file.size) return { status: 'conflict', reason: 'Truncated body' };
    if (hash.digest('hex') !== file.sha256) return { status: 'conflict', reason: 'SHA-256 mismatch' };
    return { status: 'verified' };
  } catch {
    // Transport errors and response bodies can contain untrusted data.
    return { status: 'error', reason: signal.aborted ? 'Timed out' : 'Request or body read failed' };
  } finally {
    if (response?.body && !response.bodyUsed) await response.body.cancel().catch(() => {});
  }
}

export async function verifyCdn(args, { request = globalThis.fetch, validate = publish, timeoutMs = 120_000 } = {}) {
  const { dir, tag, commit, preflight } = options(args);
  const local = [tag, '--dir', dir];
  if (commit !== undefined) local.push('--commit', commit);
  const plan = await validate(local, { env: {}, git: invalid, request: invalid });
  // Keep this read-only tool restricted to the five known public paths even
  // if a future publisher adds another release target or changes its output.
  const expected = new Set(['macos-universal.zip', 'windows-x86_64.zip', 'linux-x86_64.tar.gz']
    .map(suffix => 'anon-desktop-signer-' + tag + '-' + suffix).concat('SHA256SUMS', 'release.json'));
  if (plan.mode !== 'dry-run' || plan.tag !== tag || !/^[0-9a-f]{40}$/.test(plan.commit) ||
      (commit !== undefined && plan.commit !== commit) ||
      !Array.isArray(plan.files) || plan.files.length !== expected.size) invalid();
  for (const file of plan.files) {
    if (!expected.delete(file.name) || !Number.isSafeInteger(file.size) || file.size < 1 ||
        !/^[0-9a-f]{64}$/.test(file.sha256)) invalid();
  }
  const files = [];
  for (const file of plan.files) {
    const url = BASE + tag + '/' + file.name;
    const result = await inspect(url, file, preflight, request, timeoutMs);
    files.push({ name: file.name, url, ...result });
  }
  const ok = files.every(f => f.status === 'verified' || (preflight && f.status === 'vacant'));
  return { mode: preflight ? 'preflight' : 'verify', tag, commit: plan.commit, ok, files };
}

if (import.meta.main ?? (process.argv[1] && existsSync(process.argv[1]) &&
    realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))) {
  if (process.argv.length === 3 && process.argv[2] === '--help') console.log(USAGE);
  else try {
    const report = await verifyCdn(process.argv.slice(2));
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exitCode = 1;
  } catch {
    console.error('CDN check failed. Check the arguments and validate the five local release files.');
    console.error(USAGE);
    process.exitCode = 1;
  }
}
