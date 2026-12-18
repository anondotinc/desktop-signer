#!/usr/bin/env node
// Sign locally. Promote a separate stable announcement only after both download
// destinations serve the reviewed version. The delivery step never reads a signing key.
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import {
  closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync, writeFileSync,
} from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { confirmVacancy, loadReleaseFiles, r2Requests, verifyGitHubTag } from './publish-release.mjs';
import { verifyCdn } from './verify-cdn.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const SCHEMA = 'anon-desktop-signer-updates-v1';
const PREFIX = 'desktop-signer/updates';
const URL_NAME = 'stable.json';
const PUBLIC_FEED = 'https://downloads.anon.inc/' + PREFIX + '/' + URL_NAME;
const MAX = 16 * 1024;
const USAGE = 'node scripts/publish-update.mjs vX.Y.Z --commit SHA --published YYYY-MM-DD [--dir PATH]\n' +
  '  [--dry-run | --private-key FILE --out FILE | --feed FILE [--account-id ID --bucket downloads (--check-origin | --execute)]]\n' +
  'Default is local validation. Sign with an owner-only Ed25519 PKCS#8 PEM outside the checkout. --execute consumes only a signed file.';
const sha = data => createHash('sha256').update(data).digest('hex');
const encode = obj => Buffer.from(JSON.stringify(obj));
const text = data => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
class Failure extends Error {}
function check(ok, reason) {
  if (!ok) throw new Failure(reason);
}
const isHex = (x, n) => typeof x === 'string' && x.length === n && /^[a-f0-9]+$/.test(x) && !/^0+$/.test(x);
const fields = (obj, names) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === names.length && Object.keys(obj).every((k, i) => k === names[i]);
const date = x => typeof x === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(x) && x >= '2026-01-01' &&
  Number.isFinite(Date.parse(x)) && new Date(x).toISOString().slice(0, 10) === x;
const version = x => typeof x === 'string' && /^(0|[1-9]\d{0,4})(\.(0|[1-9]\d{0,4})){2}$/.test(x) &&
  x.split('.').every(n => Number(n) <= 65535);
const order = x => x.split('.').reduce((n, v) => n * 65536 + Number(v), 0);

function options(args) {
  const flag = { type: 'boolean' }, string = { type: 'string' };
  const { values: o, positionals, tokens } = parseArgs({
    args, allowPositionals: true, tokens: true,
    options: { 'dry-run': flag, 'check-origin': flag, execute: flag, 'private-key': string, out: string,
      feed: string, dir: string, commit: string, published: string, 'account-id': string, bucket: string },
  });
  const [tag] = positionals;
  const names = tokens.filter(t => t.kind === 'option').map(t => t.name);
  const network = Boolean(o['check-origin'] || o.execute);
  check(names.length === new Set(names).size && names.every(k => o[k] !== '') &&
    [o['dry-run'], o.execute, o['check-origin'], o['private-key']].filter(Boolean).length <= 1,
  'Duplicate, empty or conflicting options.');
  check(positionals.length === 1 && tag.startsWith('v') && version(tag.slice(1)), 'Expected one stable vX.Y.Z tag.');
  check(isHex(o.commit, 40) && date(o.published), 'Supply the full lowercase source SHA and release date.');
  check(Boolean(o['private-key']) === Boolean(o.out) && !(o.out && o.feed),
    'To sign offline, specify --private-key and --out together. To verify, use --feed.');
  if (network) {
    check(o.feed && /^[a-f0-9]{32}$/.test(o['account-id'] ?? '') && o.bucket === 'downloads',
      'Use --feed, --account-id and --bucket downloads for origin checks or delivery.');
  } else check(!o['account-id'] && !o.bucket, 'CDN options require --check-origin or --execute.');
  return { ...o, tag, network };
}

function validate(payload) {
  check(fields(payload, ['schema', 'version', 'commit', 'published', 'highlights', 'assets']) &&
    payload.schema === SCHEMA && version(payload.version) && isHex(payload.commit, 40) && date(payload.published),
  'Invalid announcement header.');
  const { highlights, assets } = payload;
  check(Array.isArray(highlights) && highlights.length >= 1 && highlights.length <= 8 &&
    new Set(highlights).size === highlights.length && highlights.every(s =>
      typeof s === 'string' && /^[ -~]{1,200}$/.test(s) && s.trim() === s),
  'Use 1 to 8 distinct, trimmed highlights of 1 to 200 printable ASCII characters each.');
  const names = new Set(['macos-universal.zip', 'windows-x86_64.zip', 'linux-x86_64.tar.gz']
    .map(suffix => 'anon-desktop-signer-v' + payload.version + '-' + suffix));
  check(Array.isArray(assets) && assets.length === 3 && assets.every(a =>
    fields(a, ['name', 'size', 'sha256']) && names.delete(a.name) && isHex(a.sha256, 64) &&
    Number.isSafeInteger(a.size) && a.size > 0 && a.size <= 128 * 1024 * 1024),
  'The announcement must describe exactly the three supported packages.');
  return payload;
}

function base64(s) {
  check(typeof s === 'string', 'Missing signed field.');
  const bytes = Buffer.from(s, 'base64');
  check(bytes.length && bytes.toString('base64') === s, 'Invalid padded base64.');
  return bytes;
}

// Accept only the compact, unambiguous serialization generated by this tool.
function verified(bytes, publicKey) {
  check(bytes.length > 0 && bytes.length <= MAX, 'Unexpected signed file size.');
  const envelope = JSON.parse(text(bytes));
  check(fields(envelope, ['payload', 'signature']) && encode(envelope).equals(bytes),
    'Unexpected signed file format.');
  const payload = base64(envelope.payload), signature = base64(envelope.signature);
  check(signature.length === 64 && verify(null, payload, publicKey, signature), 'Invalid update signature.');
  const obj = validate(JSON.parse(text(payload)));
  check(encode(obj).equals(payload), 'Unexpected payload format.');
  return obj;
}

function signFile(path, payload, root, publicKey) {
  check(process.getuid && constants.O_NOFOLLOW &&
    !realpathSync(path).startsWith(realpathSync(root) + sep) && lstatSync(path).isFile(),
  'Use a regular private key file outside the checkout on a POSIX signing host.');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let pem;
  try {
    const st = fstatSync(fd);
    check(st.isFile() && st.nlink === 1 && st.uid === process.getuid() &&
      [0o400, 0o600].includes(st.mode & 0o7777) && st.size > 0 && st.size <= 4096,
    'Use a single owner-only key file with mode 0400 or 0600.');
    pem = readFileSync(fd);
    const key = createPrivateKey({ key: pem, format: 'pem', type: 'pkcs8' });
    check(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(publicKey),
      'The signing key must match the pinned Ed25519 public key.');
    return encode({ payload: payload.toString('base64'), signature: sign(null, payload, key).toString('base64') });
  } finally {
    pem?.fill(0);
    closeSync(fd);
  }
}

function prepare(o, root, git) {
  const dir = o.dir ? resolve(o.dir) : join(root, 'target', 'notarized-releases', o.tag);
  const { files, commit, macReady } = loadReleaseFiles(dir, o.tag);
  check(commit === o.commit && macReady, 'Expected the reviewed release with notarization and Mac device unlock.');
  const fromCommit = name => {
    const file = join(root, name);
    const contents = git(['show', commit + ':' + name]).replaceAll('\r\n', '\n');
    check(contents.trim() && lstatSync(file).isFile() && contents === readFileSync(file, 'utf8').replaceAll('\r\n', '\n'),
      'Update metadata must match the reviewed commit.');
    return contents;
  };
  const pinned = fromCommit('assets/update-key.hex');
  check(pinned.endsWith('\n') && isHex(pinned.slice(0, -1), 64), 'Invalid pinned update key.');
  const publicKey = createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: 'Ed25519', x: Buffer.from(pinned.slice(0, -1), 'hex').toString('base64url'),
  } });
  const info = JSON.parse(fromCommit('assets/updates.json'));
  check(info && Object.keys(info).length === 2 && Array.isArray(info.highlights) && info.version === o.tag.slice(1),
    'Bundled highlights do not match this version.');
  const notes = fromCommit('docs/releases/' + o.tag + '.md');
  const checked = files.map(({ name, size, sha256 }) => ({ name, size, sha256 }));
  const payload = validate({ schema: SCHEMA, version: info.version, commit, published: o.published,
    highlights: info.highlights, assets: checked.slice(0, 3) });
  const data = encode(payload);
  let signed;
  if (o.out) {
    check(realpathSync(dirname(o.out)) !== realpathSync(dir), 'Keep the signed feed separate from the five downloads.');
    signed = signFile(o['private-key'], data, root, publicKey);
  } else if (o.feed) {
    const file = lstatSync(o.feed);
    check(file.isFile() && file.size <= MAX, 'Expected a bounded regular update file.');
    signed = readFileSync(o.feed);
  }
  if (signed) {
    check(encode(verified(signed, publicKey)).equals(data), 'Signed feed differs from the exact reviewed release.');
    if (o.out) writeFileSync(o.out, signed, { flag: 'wx', mode: 0o600 });
  }
  return { dir, notes, checked, payload, publicKey, signed };
}

async function read(res, limit) {
  const size = res.headers.get('content-length');
  const encoding = res.headers.get('content-encoding');
  check(res.status === 200 && res.body && !res.headers.has('content-range') &&
    (encoding === null || encoding.toLowerCase() === 'identity') &&
    (size === null || (/^\d+$/.test(size) && Number(size) <= limit)), 'Unexpected delivery response.');
  const chunks = [];
  let count = 0;
  for await (const chunk of res.body) {
    count += chunk.byteLength;
    check(count <= limit, 'Response exceeded the size limit.');
    chunks.push(chunk);
  }
  check(size === null || Number(size) === count, 'Truncated delivery response.');
  return Buffer.concat(chunks);
}

async function publicGet(send, url, limit) {
  const res = await send(url, { method: 'GET', headers: {
    'accept-encoding': 'identity', 'user-agent': 'anon-desktop-signer-update-publisher',
  } });
  try {
    check(res.url === url && res.redirected === false, 'Unexpected public response URL.');
    return await read(res, limit);
  } finally {
    if (res.body && !res.bodyUsed) await res.body.cancel();
  }
}

async function checkDownloads(o, { dir, checked, notes }, send) {
  const { tag, commit } = o;
  const report = await verifyCdn([tag, '--dir', dir, '--commit', commit], {
    request: send,
    validate: async () => ({ mode: 'dry-run', tag, commit, files: checked }),
  });
  check(report.ok, 'Public CDN files must match the approved release before announcing it.');
  const api = async path => JSON.parse(text(await publicGet(send,
    'https://api.github.com/repos/anondotinc/desktop-signer' + path, 256 * 1024)));
  await verifyGitHubTag(api, tag, commit);
  const release = await api('/releases/latest');
  check(release.tag_name === tag && release.name === 'Anon Desktop Signer ' + tag && release.published_at &&
    release.draft === false && release.prerelease === false &&
    release.body?.replaceAll('\r\n', '\n').trimEnd() === notes.trimEnd(),
  'The latest public GitHub release must match the reviewed tag and notes.');
  check(Array.isArray(release.assets) && release.assets.length === checked.length && checked.every(file =>
    release.assets.some(a => a.name === file.name && a.state === 'uploaded' &&
      a.size === file.size && a.digest === 'sha256:' + file.sha256)),
  'Public GitHub assets must match all five approved files.');
}

async function current(origin, file, publicKey) {
  const res = await origin('GET', file);
  try {
    if (res.status === 404) {
      check(!res.headers.has('content-range') && (res.headers.get('content-encoding') ?? 'identity').toLowerCase() === 'identity',
        'Unexpected partial or encoded origin response.');
      await confirmVacancy(res, file, res.headers.get('content-length'));
      return null;
    }
    const body = await read(res, MAX);
    const etag = res.headers.get('etag');
    check(/^"[0-9a-f]{32}"$/i.test(etag ?? ''), 'Expected the strong ETag of the current single-part update.');
    return { body, etag, payload: verified(body, publicKey) };
  } finally {
    if (res.body && !res.bodyUsed) await res.body.cancel();
  }
}

async function promote(o, local, { git, env, request }) {
  const { publicKey, signed, payload } = local;
  const file = { name: URL_NAME, data: signed, sha256: sha(signed) };
  const id = env.ANON_RELEASE_R2_ACCESS_KEY_ID, secret = env.ANON_RELEASE_R2_SECRET_ACCESS_KEY;
  check(id && secret, 'Dedicated release R2 credentials required.');
  const send = (url, init) => request(url, { ...init, redirect: 'error', credentials: 'omit',
    referrerPolicy: 'no-referrer', cache: 'no-store', signal: init.signal ?? AbortSignal.timeout(30_000) });
  const origin = r2Requests({ account: o['account-id'], bucket: o.bucket, prefix: PREFIX }, id, secret, send);
  const prior = await current(origin, file, publicKey);
  const same = prior?.body.equals(signed);
  if (prior && !same) {
    check(order(payload.version) > order(prior.payload.version) && payload.published >= prior.payload.published,
      'Refusing an older or conflicting announcement.');
  }
  if (o['check-origin']) return { mode: 'check-origin', status: same ? 'identical' : prior ? 'newer' : 'vacant' };
  check(payload.published <= new Date().toISOString().slice(0, 10), 'The publication date has not arrived.');
  check(git(['rev-parse', '--verify', 'refs/tags/' + o.tag + '^{commit}']).trim() === o.commit,
    'The local release tag does not match the approved commit.');
  await checkDownloads(o, local, send);
  if (!same) {
    // Creation uses If-None-Match: *. Updates use the precise ETag read above.
    const res = await origin('PUT', file, { etag: prior?.etag, cacheControl: 'no-store, max-age=0' });
    await res.body?.cancel();
    check([200, 201, 204, 409, 412].includes(res.status), 'Conditional upload failed. Check the origin before retrying.');
  }
  check((await current(origin, file, publicKey))?.body.equals(signed),
    'The origin no longer matches the intended announcement. Inspect the current feed before retrying.');
  check((await publicGet(send, PUBLIC_FEED, MAX)).equals(signed),
    'The origin matches but the public feed differs. Check caching and retry without changing the announcement.');
  return { mode: 'executed', status: same ? 'unchanged' : 'verified' };
}

export async function publishUpdate(args, {
  root = ROOT, env = process.env, request = globalThis.fetch,
  git = argv => execFileSync('git', argv, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1' } }),
} = {}) {
  const o = options(args);
  const local = prepare(o, root, git);
  const result = o.network ? await promote(o, local, { git, env, request })
    : { mode: o.out ? 'signed' : 'dry-run', status: local.signed ? 'verified' : 'unsigned' };
  return { ...result, url: PUBLIC_FEED, payload: local.payload,
    payloadSha256: sha(encode(local.payload)), feedSha256: local.signed ? sha(local.signed) : null };
}

if (import.meta.main ?? (process.argv[1] && existsSync(process.argv[1]) &&
    realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))) {
  if (process.argv.length === 3 && process.argv[2] === '--help') console.log(USAGE);
  else try {
    console.log(JSON.stringify(await publishUpdate(process.argv.slice(2)), null, 2));
  } catch (error) {
    console.error(error instanceof Failure ? error.message : 'Update check failed. Check files, Git references, signature and connectivity.');
    console.error(USAGE);
    process.exitCode = 1;
  }
}
