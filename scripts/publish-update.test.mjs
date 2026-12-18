import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { publishUpdate } from './publish-update.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const text = value => Buffer.from(JSON.stringify(value));
const tag = 'v0.1.0', commit = 'a'.repeat(40), published = '2026-01-01';
const base = [tag, '--commit', commit, '--published', published];
const destination = ['--account-id', '1'.repeat(32), '--bucket', 'downloads'];
const cdn = 'https://downloads.anon.inc/desktop-signer/';
const publicFeed = cdn + 'updates/stable.json';
const origin = 'https://' + destination[1] + '.r2.cloudflarestorage.com/downloads/desktop-signer/updates/stable.json';
const api = 'https://api.github.com/repos/anondotinc/desktop-signer';
const etag = '"' + 'b'.repeat(32) + '"';
const response = (url, body, init = {}) => Object.defineProperty(new Response(body, init), 'url', { value: url });
const deny = () => assert.fail('Unexpected delivery operation');
const denied = new Proxy({}, { get: deny });
const signPayload = (privateKey, value) => {
  const bytes = text(value);
  return text({ payload: bytes.toString('base64'), signature: sign(null, bytes, privateKey).toString('base64') });
};

async function fixture(t) {
  const tmp = mkdtempSync(join(tmpdir(), 'signer-updates-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const root = join(tmp, 'repo'), dir = join(root, 'target', 'notarized-releases', tag);
  for (const path of [dir, join(root, 'assets'), join(root, 'docs/releases')]) mkdirSync(path, { recursive: true });
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const key = join(tmp, 'synthetic.pem'), feed = join(tmp, 'signed.json');
  writeFileSync(key, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const pin = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex') + '\n';
  const info = { version: '0.1.0', highlights: ['First release.', 'Check an update offline.'] };
  const notes = 'Desktop Signer\nFirst release.\n';
  const source = {
    'assets/update-key.hex': pin, 'assets/updates.json': JSON.stringify(info),
    ['docs/releases/' + tag + '.md']: notes,
  };
  for (const [name, value] of Object.entries(source)) writeFileSync(join(root, name), value);
  const git = args => {
    if (args[0] === 'show') {
      assert.equal(args[1].slice(0, 41), commit + ':');
      return source[args[1].slice(41)];
    }
    assert.deepEqual(args, ['rev-parse', '--verify', 'refs/tags/' + tag + '^{commit}']);
    return commit;
  };
  const packages = new Map();
  function file(name, bytes) {
    writeFileSync(join(dir, name), bytes);
    packages.set(name, bytes);
    return { name, sha256: sha(bytes), size: bytes.length };
  }
  const assets = ['macos-universal.zip', 'windows-x86_64.zip', 'linux-x86_64.tar.gz'].map(suffix =>
    file('anon-desktop-signer-' + tag + '-' + suffix, Buffer.from('synthetic ' + suffix)));
  function stage(changes = {}) {
    const manifest = file('release.json', text({ version: info.version, tag, commit, macos_notarized: true,
      macos_device_unlock: true, prerelease: false, assets, ...changes }));
    file('SHA256SUMS', Buffer.from([...assets, manifest].map(a => a.sha256 + '  ' + a.name + '\n').join('')));
  }
  stage();
  const args = [...base, '--feed', feed];
  const env = { ANON_RELEASE_R2_ACCESS_KEY_ID: 'mock', ANON_RELEASE_R2_SECRET_ACCESS_KEY: 'synthetic' };
  const offline = { root, git, env: denied, request: deny };
  const plan = await publishUpdate(base, offline);
  const signed = signPayload(privateKey, plan.payload);
  writeFileSync(feed, signed);
  const s = { root, git, env, offline, key, publicKey, privateKey, feed, dir, stage, plan, args, signed,
    info, source, packages, writes: 0, requests: [], body: null,
    release: { name: 'Anon Desktop Signer ' + tag, tag_name: tag, body: notes, published_at: published,
      prerelease: false, draft: false,
      assets: [...packages].map(([name, b]) => ({ name, size: b.length, digest: 'sha256:' + sha(b), state: 'uploaded' })),
    },
  };
  s.normal = async (url, { method, headers, body, credentials, redirect, signal }) => {
    s.requests.push(url);
    assert.equal(redirect, 'error');
    assert.equal(credentials, 'omit');
    assert.ok(signal);
    if (url === origin) {
      assert.match(headers.authorization, /Credential=mock\//);
      if (method === 'PUT') {
        s.writes++;
        assert.equal(headers['content-type'], 'application/json');
        assert.equal(headers['cache-control'], 'no-store, max-age=0');
        assert.equal(headers['x-amz-content-sha256'], sha(signed));
        assert.equal(headers['if-match'], s.body ? etag : undefined);
        assert.equal(headers['if-none-match'], s.body ? undefined : '*');
        assert.match(headers.authorization, s.body ? /;if-match;/ : /;if-none-match;/);
        assert.deepEqual(body, signed);
        assert.equal(s.requests.filter(u => u.startsWith(cdn + tag)).length, 5);
        assert.ok(s.requests.includes(api + '/releases/latest'));
        s.body = body;
        return response(url, null);
      }
      assert.equal(method, 'GET');
      return s.body ? response(url, s.body, { headers: { etag } }) :
        response(url, '<Error><Code>NoSuchKey</Code></Error>', { status: 404 });
    }
    assert.equal(method, 'GET');
    assert.equal(headers.authorization, undefined);
    if (url === api + '/git/ref/tags/' + tag) return response(url, text({
      ref: 'refs/tags/' + tag, object: { type: 'commit', sha: commit },
    }));
    if (url === api + '/releases/latest') return response(url, text(s.release));
    if (url === publicFeed) return response(url, s.body);
    assert.ok(url.startsWith(cdn + tag + '/'));
    const object = packages.get(url.split('/').at(-1));
    return response(url, object, { status: object ? 200 : 404 });
  };
  s.request = s.normal;
  s.origin = () => publishUpdate([...args, ...destination, '--check-origin'], s);
  s.promote = () => publishUpdate([...args, ...destination, '--execute'], s);
  return s;
}

test('local dry run, signing and verification require no credentials, network or tag', async t => {
  const s = await fixture(t);
  assert.equal(s.plan.mode, 'dry-run');
  assert.equal(s.plan.status, 'unsigned');
  assert.equal(s.plan.url, publicFeed);
  const payload = s.plan.payload;
  assert.deepEqual(Object.keys(payload), ['schema', 'version', 'commit', 'published', 'highlights', 'assets']);
  assert.equal(payload.schema, 'anon-desktop-signer-updates-v1');
  assert.deepEqual(payload.highlights, s.info.highlights);
  assert.equal(payload.assets.length, 3);
  const sealed = await publishUpdate(s.args, s.offline);
  assert.equal(sealed.status, 'verified');
  assert.equal(sealed.feedSha256, sha(s.signed));
  if (process.platform === 'win32') return;
  const output = join(s.root, 'target/update.json');
  const signArgs = [...base, '--private-key', s.key, '--out', output];
  assert.equal((await publishUpdate(signArgs, s.offline)).mode, 'signed');
  const feed = readFileSync(output);
  assert.deepEqual(feed, s.signed);
  const envelope = JSON.parse(feed);
  assert.deepEqual(Buffer.from(envelope.payload, 'base64'), text(payload));
  assert(verify(null, text(payload), s.publicKey, Buffer.from(envelope.signature, 'base64')));
  await assert.rejects(publishUpdate(signArgs, s.offline));
  await assert.rejects(publishUpdate([...base, '--private-key', s.key, '--out', join(s.dir, 'extra.json')], s.offline));
  assert.equal(readdirSync(s.dir).length, 5);
});

test('signing refuses loose permissions, local or linked keys and a mismatched issuer', { skip: process.platform === 'win32' }, async t => {
  const s = await fixture(t);
  const output = join(s.root, 'target/update.json');
  const rejected = async key => {
    await assert.rejects(publishUpdate([...base, '--private-key', key, '--out', output], s.offline));
    assert(!existsSync(output));
  };
  const link = s.key + '.link';
  symlinkSync(s.key, link);
  await rejected(link);
  const internal = join(s.root, 'example.pem');
  writeFileSync(internal, readFileSync(s.key), { mode: 0o600 });
  await rejected(internal);
  chmodSync(s.key, 0o640);
  await rejected(s.key);
  chmodSync(s.key, 0o600);
  writeFileSync(s.key, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }));
  await rejected(s.key);
});

test('invalid flags, refs and date are refused before I/O', async () => {
  for (const invalid of [
    [], [...base, '--execute'], [...base, '--commit', commit], [...base, '--private-key', 'key'], [...base, '--out', 'file'],
    [...base, '--execute', '--dry-run'], [...base, '--check-origin', '--execute'], [...base, '--unknown'],
    [...base, '--private-key', 'test', '--out', 'file', '--feed', 'name'], [...base, ...destination],
    ['v1.0.0-beta', ...base.slice(1)], ['v65536.0.0', ...base.slice(1)], ['v00.1.0', ...base.slice(1)],
    [tag, '--commit', '0'.repeat(40), '--published', published],
    ...['2025-12-31', '2026-02-29', '2026-2-1'].map(d => [...base.slice(0, 4), d]),
  ]) await assert.rejects(publishUpdate(invalid, { git: deny, env: denied, request: deny }));
});

test('pins source, release channel, notarization, signing key and highlights', async t => {
  const s = await fixture(t);
  const reject = () => assert.rejects(publishUpdate(base, s.offline));
  for (const changes of [
    { macos_notarized: false, macos_device_unlock: false }, { prerelease: true }, { commit: 'f'.repeat(40) },
  ]) {
    s.stage(changes);
    await reject();
  }
  s.stage();
  for (const [name, original] of Object.entries(s.source)) {
    writeFileSync(join(s.root, name), 'Local edit');
    await reject();
    writeFileSync(join(s.root, name), original);
  }
  for (const highlights of [[], [''], [' x'], ['x '], ['a','a'], ['x\nmore'], ['bad\u200dtext'], ['x'.repeat(201)],
    Array.from({ length: 9 }, (_, i) => String(i))]) {
    const body = JSON.stringify({ ...s.info, highlights });
    s.source['assets/updates.json'] = body;
    writeFileSync(join(s.root, 'assets/updates.json'), body);
    await reject();
  }
});

test('refuses noncanonical or altered signed envelopes before contacting the origin', async t => {
  const s = await fixture(t);
  const envelope = JSON.parse(s.signed);
  const payload = s.plan.payload;
  const altered = { ...payload, highlights: ['Different announcement.'] };
  const extra = { ...payload, url: 'https://invalid.example' };
  for (const data of [
    text({ ...envelope, signature: envelope.signature.slice(0, -2) }),
    text({ ...envelope, payload: text(altered).toString('base64') }),
    text({ ...envelope, published }), Buffer.alloc(16385),
    text({ signature: envelope.signature, payload: envelope.payload }),
    signPayload(s.privateKey, { version: payload.version, ...payload }),
    signPayload(s.privateKey, { ...payload, assets: payload.assets.map(a => ({ size: a.size, ...a })) }),
    signPayload(s.privateKey, altered), signPayload(s.privateKey, extra),
    signPayload(s.privateKey, { ...payload, published: '2026-02-29' }),
    signPayload(s.privateKey, { ...payload, commit: '0'.repeat(40) }),
    signPayload(s.privateKey, { ...payload, assets: [payload.assets[1], ...payload.assets.slice(1)] }),
  ]) {
    writeFileSync(s.feed, data);
    await assert.rejects(s.promote());
    assert.deepEqual(s.requests, []);
  }
});

function oldFeed(s, version = '0.0.9', changes = {}) {
  const assets = s.plan.payload.assets.map(a => ({ ...a, name: a.name.replace('0.1.0', version) }));
  return signPayload(s.privateKey, { ...s.plan.payload, version, assets, ...changes });
}

test('origin preflight is GET-only and reads the exact pointer in the downloads bucket', async t => {
  const s = await fixture(t);
  assert.equal((await s.origin()).status, 'vacant');
  s.body = oldFeed(s);
  assert.equal((await s.origin()).status, 'newer');
  s.body = s.signed;
  assert.equal((await s.origin()).status, 'identical');
  assert.deepEqual(s.requests, [origin, origin, origin]);
  assert.equal(s.writes, 0);
});

test('read errors, altered prior announcements, and lower or conflicting versions never write', async t => {
  const s = await fixture(t);
  for (const body of [
    oldFeed(s, '0.1.1'), oldFeed(s, '0.10.0'), oldFeed(s, '1.0.0'),
    oldFeed(s, '0.1.0', { highlights: ['Conflicting notes'] }),
    oldFeed(s, '0.0.9', { published: '2026-02-02' }),
    oldFeed(s, '0.0.9', { schema: 'other-app' }),
    oldFeed(s, '0.0.9', { assets: s.plan.payload.assets }),
    oldFeed(s, '0.0.9', { assets: s.plan.payload.assets.map(a => ({ ...a, size: 0 })) }),
    Buffer.from('corrupt'), Buffer.alloc(16 * 1024 + 1),
  ]) {
    s.body = body;
    await assert.rejects(s.promote());
  }
  for (const res of [
    response(origin, 'Not found', { status: 404 }),
    response(origin, '', { status: 403 }),
    response(origin, '', { status: 301 }),
    response(origin + '.moved', oldFeed(s), { headers: { etag } }),
    response(origin, oldFeed(s)),
    response(origin, oldFeed(s), { headers: { etag: 'W/' + etag } }),
    response(origin, oldFeed(s), { headers: { etag, 'content-length': '400' } }),
    response(origin, oldFeed(s), { headers: { etag, 'content-encoding': 'gzip' } }),
  ]) {
    s.request = async (url, { method }) => {
      assert.equal(url, origin);
      assert.equal(method, 'GET');
      return res;
    };
    await assert.rejects(s.promote());
  }
  assert.equal(s.writes, 0);
  assert(s.requests.every(u => u === origin));
});

test('promotes only after verifying the public release and all five downloads, then verifies origin and CDN', async t => {
  const s = await fixture(t);
  assert.equal((await s.promote()).status, 'verified');
  assert.deepEqual(s.requests.slice(-3), [origin, origin, publicFeed]);
  assert.equal(s.writes, 1);
  assert.equal((await s.promote()).status, 'unchanged');
  assert.equal(s.writes, 1);
});

test('uses the matching origin ETag to advance an older version', async t => {
  const s = await fixture(t);
  s.body = oldFeed(s);
  assert.equal((await s.promote()).status, 'verified');
  assert.equal(s.writes, 1);
  assert.deepEqual(s.body, s.signed);
});

test('stops if tag, notes, release or either package inventory differs', async t => {
  const s = await fixture(t);
  const git = s.git;
  s.git = args => args[0] === 'show' ? git(args) : 'b'.repeat(40);
  await assert.rejects(s.promote());
  s.git = git;
  s.request = (url, init) => url.includes('/git/ref/tags/') ? response(url, text({
    ref: 'refs/tags/' + tag, object: { type: 'commit', sha: 'b'.repeat(40) },
  })) : s.normal(url, init);
  await assert.rejects(s.promote());
  s.request = s.normal;
  const release = s.release;
  for (const changes of [
    { draft: true }, { prerelease: true }, { published_at: null }, { tag_name: 'v0.1.1' }, { name: 'Other' },
    { body: 'Other notes' }, { assets: release.assets.slice(1) }, { assets: [...release.assets, {}] },
    { assets: release.assets.map(a => ({ ...a, digest: 'sha256:' + '0'.repeat(64) })) },
  ]) {
    s.release = { ...release, ...changes };
    await assert.rejects(s.promote());
  }
  s.release = release;
  for (const [name, bytes] of s.packages) {
    s.packages.set(name, Buffer.from('wrong'));
    await assert.rejects(s.promote());
    s.packages.set(name, bytes);
  }
  assert.equal(s.writes, 0);
  assert.equal(s.body, null);
});

test('a failed write or concurrent release is accepted only if both readbacks are identical', async t => {
  for (const status of [409, 412, 200]) {
    const s = await fixture(t);
    let conflict = true;
    s.request = async (url, init) => {
      if (init.method !== 'PUT') return s.normal(url, init);
      s.body = conflict ? oldFeed(s, '0.1.1') : s.signed;
      return response(url, null, { status });
    };
    await assert.rejects(s.promote());
    assert(!s.requests.includes(publicFeed));
    conflict = false;
    s.body = null;
    assert.equal((await s.promote()).status, 'verified');
  }
});

test('a stale public pointer fails delivery verification and a retry does not overwrite it', async t => {
  const s = await fixture(t);
  s.request = async (url, init) => url === publicFeed ? response(url, oldFeed(s)) : s.normal(url, init);
  await assert.rejects(s.promote(), /public feed differs/);
  assert.deepEqual(s.body, s.signed);
  s.request = s.normal;
  assert.equal((await s.promote()).status, 'unchanged');
  assert.equal(s.writes, 1);
});
test('the actual CLI works in an isolated public source checkout, with no private project or ambient credentials',
  { skip: process.platform === 'win32' }, async t => {
    const s = await fixture(t);
    const cwd = s.root;
    const scripts = join(cwd, 'scripts');
    mkdirSync(scripts);
    for (const name of ['publish-update.mjs', 'publish-release.mjs', 'verify-cdn.mjs']) {
      copyFileSync(new URL('./' + name, import.meta.url), join(scripts, name));
    }
    const opts = { cwd, encoding: 'utf8', env: { HOME: cwd, PATH: process.env.PATH,
      GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' } };
    const git = (...args) => execFileSync('git', args, opts).trim();
    git('init', '--quiet', '--initial-branch=codex/publisher-fixture');
    git('add', '--', 'scripts', 'assets', 'docs');
    git('-c', 'user.name=Synthetic', '-c', 'user.email=test@example.invalid', 'commit', '-q', '-m', 'Synthetic release');
    const reviewed = git('rev-parse', 'HEAD');
    s.stage({ commit: reviewed });
    const output = join(cwd, 'target/stable.json');
    const run = (...args) => spawnSync(process.execPath, [
      'scripts/publish-update.mjs', tag, '--dir', s.dir, '--commit', reviewed, '--published', published, ...args,
    ], opts);
    const check = run();
    assert.equal(check.status, 0);
    assert.equal(JSON.parse(check.stdout).payload.commit, reviewed);
    const signed = run('--private-key', s.key, '--out', output);
    assert.equal(signed.status, 0);
    const verified = run('--feed', output);
    assert.equal(verified.status, 0);
    assert.equal(JSON.parse(verified.stdout).feedSha256, JSON.parse(signed.stdout).feedSha256);
    const invalid = run('--private-key', s.key + '-missing', '--out', output);
    assert.equal(invalid.status, 1);
    for (const result of [check, signed, verified, invalid]) {
      assert(!result.stdout.includes(s.key) && !result.stderr.includes(s.key));
      assert(!result.stdout.includes(cwd) && !result.stderr.includes(cwd));
    }
    assert.equal(readdirSync(s.dir).length, 5);
  });
