import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { publish } from './publish-release.mjs';

const tag = 'v0.1.0', commit = 'a'.repeat(40), notes = 'Anon Desktop Signer v0.1.0\nFirst release.\n';
const title = 'Anon Desktop Signer v0.1.0';
const execute = ['--commit', commit, '--execute'];
const unsigned = { macos_notarized: false, macos_device_unlock: false };
const account = '0'.repeat(32);
const cdn = ['--cdn', '--account-id', account, '--bucket', 'test-apps', '--prefix', 'desktop/signer'];
const both = [tag, '--github', ...cdn];
const origin = [tag, ...cdn, '--commit', commit, '--check-origin'];
const sha = data => createHash('sha256').update(data).digest('hex');
const denied = () => assert.fail('Unexpected external operation');
const noKey = '<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>NoSuchKey</Code><Message>Absent</Message></Error>';
const reply = (url, body, init) => Object.defineProperty(new Response(body, init), 'url', { value: url });

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'signer-publish-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'target', 'releases', tag);
  mkdirSync(dir, { recursive: true });
  mkdirSync(join(root, 'docs', 'releases'), { recursive: true });
  writeFileSync(join(root, 'docs', 'releases', tag + '.md'), notes);
  const assets = ['linux-x86_64.tar.gz', 'macos-universal.zip', 'windows-x86_64.zip'].map(suffix => {
    const name = 'anon-desktop-signer-' + tag + '-' + suffix;
    writeFileSync(join(dir, name), suffix);
    return { name, size: suffix.length, sha256: sha(suffix) };
  });
  function stage(changes = {}) {
    const manifest = JSON.stringify({ tag, version: tag.slice(1), commit, prerelease: false,
      macos_notarized: true, macos_device_unlock: true, assets, ...changes });
    writeFileSync(join(dir, 'release.json'), manifest);
    const list = [...assets, { name: 'release.json', sha256: sha(manifest) }];
    writeFileSync(join(dir, 'SHA256SUMS'), list.map(f => f.sha256 + '  ' + f.name + '\n').join(''));
  }
  stage();
  return { root, dir, assets, stage };
}

// An in-memory draft and object store. No ambient credentials, Git or network.
function service(t) {
  const s = { ...fixture(t), github: new Map(), r2: new Map(), writes: [], remote: commit };
  const env = { GH_TOKEN: 'synthetic', ANON_RELEASE_R2_ACCESS_KEY_ID: 'example', ANON_RELEASE_R2_SECRET_ACCESS_KEY: 'mock' };
  const git = args => {
    if (args[0] === 'show') {
      assert.equal(args[1], commit + ':docs/releases/' + tag + '.md');
      return notes;
    }
    assert.deepEqual(args, ['rev-parse', '--verify', 'refs/tags/' + tag + '^{commit}']);
    return commit;
  };
  async function request(url, { method, headers, body, redirect }) {
    assert.equal(redirect, 'error');
    const { hostname, pathname, searchParams } = new URL(url);
    if (method !== 'GET') s.writes.push(pathname);
    if (hostname === account + '.r2.cloudflarestorage.com') {
      const name = pathname.split('/').at(-1);
      assert.equal(pathname, '/test-apps/desktop/signer/' + tag + '/' + name);
      assert.match(headers.authorization, /^AWS4-HMAC-SHA256 Credential=example\/\d{8}\/auto\/s3\/aws4_request,/);
      if (method === 'GET') {
        assert.equal(headers['accept-encoding'], 'identity');
        if (name === 'release.json' && !s.r2.has(name)) s.afterPreflight?.();
        if (!s.r2.has(name)) return reply(url, noKey, { status: 404 });
        const bytes = s.r2.get(name);
        return reply(url, bytes, { headers: s.r2Headers?.(bytes) });
      }
      assert.equal(method, 'PUT');
      assert.equal(headers['if-none-match'], '*');
      assert.equal(headers['x-amz-content-sha256'], sha(body));
      assert.match(headers.authorization, /SignedHeaders=content-type;host;if-none-match;x-amz-content-sha256;x-amz-date,/);
      assert.deepEqual(body, readFileSync(join(s.dir, name)));
      assert(!s.r2.has(name), 'existing bytes must be skipped');
      if (s.race) {
        s.r2.set(name, s.race === 'same' ? body : Buffer.from('conflict'));
        return reply(url, null, { status: 412 });
      }
      s.r2.set(name, body);
      return reply(url, null);
    }
    assert.equal(headers.authorization, 'Bearer synthetic');
    const base = '/repos/anondotinc/desktop-signer';
    assert(pathname.startsWith(base));
    const path = pathname.slice(base.length);
    if (hostname === 'uploads.github.com') {
      assert.equal(method, 'POST');
      assert.equal(path, '/releases/33/assets');
      assert.equal(s.release.draft, true);
      const name = searchParams.get('name');
      assert(!s.github.has(name), 'duplicate upload');
      assert.deepEqual(body, readFileSync(join(s.dir, name)));
      if (s.interrupt && s.github.size === 2) return new Response(null, { status: 503 });
      const asset = { name, state: 'uploaded', size: body.length, digest: 'sha256:' + sha(body) };
      s.github.set(name, asset);
      const receipt = Response.json(asset, { status: 201 });
      if (s.github.size === 5) s.afterUpload?.();
      return receipt;
    }
    assert.equal(hostname, 'api.github.com');
    if (method === 'POST') {
      assert.equal(path, '/releases');
      assert(!s.release);
      s.release = { id: 33, ...JSON.parse(body) };
      assert.equal(s.release.draft, true);
      assert.equal(s.release.prerelease, false);
      assert.equal(s.release.target_commitish, commit);
      assert.equal(s.release.name, title);
      assert.equal(s.release.body, notes);
      return Response.json(s.release, { status: 201 });
    }
    assert.equal(method, 'GET');
    const annotated = s.annotated ?? 'b'.repeat(40);
    if (path === '/git/ref/tags/' + tag) return Response.json({ ref: 'refs/tags/' + tag, object: { type: 'tag', sha: annotated } });
    if (path === '/git/tags/' + annotated) return Response.json({ object: { type: 'commit', sha: s.remote } });
    if (path === '/releases') return Response.json(s.release ? [s.release] : []);
    if (path === '/releases/33') return Response.json(s.release);
    if (path === '/releases/33/assets') return Response.json([...s.github.values()]);
    return denied();
  }
  s.run = (args = both) => publish([...args, ...execute], { root: s.root, git, env, request });
  s.reads = [];
  s.checkOrigin = (respond = request) => publish(origin, {
    root: s.root, git: denied,
    env: new Proxy(env, { get: (source, key) => key.startsWith('ANON_RELEASE_R2_') ? source[key] : denied() }),
    request(url, init) {
      assert.equal(init.method, 'GET');
      assert.equal(init.body, undefined);
      assert.equal(init.redirect, 'error');
      assert(init.signal instanceof AbortSignal);
      s.reads.push(url);
      return respond(url, init);
    },
  });
  return s;
}

test('dry run validates five files without credentials, Git or network', async t => {
  const { root, dir, stage } = fixture(t);
  stage(unsigned);
  const offline = { root, env: new Proxy({}, { get: denied }), request: denied, git: denied };
  const plan = await publish([...both, '--dir', dir], offline);
  assert.equal(plan.mode, 'dry-run');
  assert.equal(plan.files.length, 5);
  assert.equal(plan.cdn, 'test-apps/desktop/signer/' + tag);
  assert.equal(plan.githubDraft, 'anondotinc/desktop-signer');
  assert.equal((await publish([tag], offline)).mode, 'dry-run');
  for (const args of [[tag, '--execute'], [...both, '--execute', '--dry-run'], ['v0.1.0/../other'], [tag, '--cdn'],
    [tag, '--bucket', 'other'], [tag, ...cdn.slice(0, -1), '../catalog'], [...both, '--prefix', 'other']]) {
    await assert.rejects(publish(args, offline), /tag|options|--/);
  }
});

test('unsigned CI files cannot be published to either target or silently replaced by a signed sibling', async t => {
  const { root, dir, stage } = fixture(t);
  const signed = join(root, 'target', 'notarized-releases', tag);
  cpSync(dir, signed, { recursive: true });
  stage(unsigned);
  // Even release notes must be unnecessary for rejecting an unsigned candidate.
  rmSync(join(root, 'docs', 'releases', tag + '.md'));
  const snapshot = path => readdirSync(path).sort().map(name => [name, readFileSync(join(path, name))]);
  const before = [snapshot(dir), snapshot(signed)];
  const offline = { root, env: new Proxy({}, { get: denied }), request: denied, git: denied };
  for (const args of [[tag, '--github'], [tag, ...cdn], both]) {
    await assert.rejects(publish([...args, ...execute], offline),
      /notarized Mac app with device unlock.*--dir target\/notarized-releases\/v0\.1\.0/);
  }
  assert.deepEqual([snapshot(dir), snapshot(signed)], before);
});

test('explicitly selecting the signed directory publishes its five verified files to both mocks', async t => {
  const s = service(t);
  const signed = join(s.root, 'target', 'notarized-releases', tag);
  cpSync(s.dir, signed, { recursive: true });
  s.stage(unsigned);
  s.dir = signed;
  await s.run([...both, '--dir', signed]);
  assert.equal(s.github.size, 5);
  assert.equal(s.r2.size, 5);
});

test('requires both Mac flags as matching booleans, including during offline validation', async t => {
  const { root, stage } = fixture(t);
  const offline = { root, env: new Proxy({}, { get: denied }), request: denied, git: denied };
  for (const patch of [
    { macos_notarized: false }, { macos_device_unlock: false },
    { macos_device_unlock: undefined }, { macos_device_unlock: 'true' },
    { macos_notarized: undefined, macos_device_unlock: undefined },
    { macos_notarized: 1, macos_device_unlock: 1 },
  ]) {
    stage(patch);
    for (const args of [[tag], [...both, '--dry-run'], [...both, ...execute], origin]) {
      await assert.rejects(publish(args, offline), /macos_notarized and macos_device_unlock.*--dir target\/notarized-releases\/v0\.1\.0/);
    }
  }
});

test('pins the exact reviewed commit before using Git, credentials or the network', async t => {
  const { root } = fixture(t);
  const offline = { root, request: denied, git: denied, env: new Proxy({}, { get: denied }) };
  for (const args of [[tag, '--github'], [tag, ...cdn], both]) {
    await assert.rejects(publish([...args, '--execute'], offline), /requires --commit/);
    for (const suffix of [[], ['--execute']]) {
      await assert.rejects(publish([...args, '--commit', 'b'.repeat(40), ...suffix], offline), /manifest does not match --commit/);
    }
  }
  for (const value of ['', 'HEAD', commit.slice(0, 7), 'x'.repeat(40), commit + '1']) {
    await assert.rejects(publish([tag, '--commit', value], offline), /40-digit hexadecimal/);
  }
  await assert.rejects(publish([tag, '--commit', commit, '--commit', commit], offline), /Duplicate/);
  assert.equal((await publish([tag, '--commit', commit.toUpperCase()], offline)).commit, commit);
});

test('origin preflight requires an explicit destination and a pinned candidate, disallows writes and GitHub', async t => {
  const { root } = fixture(t);
  const offline = { root, request: denied, git: denied, env: new Proxy({}, { get: denied }) };
  for (const suffix of ['--github', '--execute', '--dry-run', '--check-origin']) {
    await assert.rejects(publish([...origin, suffix], offline), /conflicting options|without --github/);
  }
  await assert.rejects(publish([tag, '--check-origin', '--commit', commit], offline), /requires --cdn/);
  await assert.rejects(publish([tag, ...cdn, '--check-origin'], offline), /requires --commit/);
  await assert.rejects(publish([tag, ...cdn, '--check-origin', '--commit', 'b'.repeat(40)], offline), /manifest does not match/);
  for (const flag of ['--account-id', '--bucket', '--prefix']) {
    const args = [...origin];
    args.splice(args.indexOf(flag), 2);
    await assert.rejects(publish(args, offline), /Specify/);
    const malformed = [...origin];
    malformed[malformed.indexOf(flag) + 1] = '../example.invalid';
    await assert.rejects(publish(malformed, offline), /Specify/);
  }
  await assert.rejects(publish(origin, { ...offline, env: {} }), /Dedicated release R2 credentials/);
});

test('origin preflight does exactly five signed GETs without a local tag, writes or private output', async t => {
  const s = service(t);
  const existing = [s.assets[1].name, 'SHA256SUMS'];
  for (const name of existing) s.r2.set(name, readFileSync(join(s.dir, name)));
  const report = await s.checkOrigin();
  assert.equal(report.mode, 'check-origin');
  assert.equal(report.commit, commit);
  assert.equal(report.githubDraft, null);
  assert.equal(report.cdn, 'test-apps/desktop/signer/' + tag);
  assert.equal(report.files.length, 5);
  assert.equal(new Set(s.reads).size, 5);
  assert.deepEqual(s.reads, report.files.map(f => 'https://' + account + '.r2.cloudflarestorage.com/' + report.cdn + '/' + f.name));
  for (const file of report.files) {
    assert.equal(file.status, existing.includes(file.name) ? 'identical' : 'vacant');
    assert.equal(file.sha256, sha(readFileSync(join(s.dir, file.name))));
  }
  assert.doesNotMatch(JSON.stringify(report), /example|mock|synthetic|Credential|Authorization|00000000000000000000000000000000/i);
  assert.deepEqual(s.writes, []);
  assert.equal(s.r2.size, existing.length);
});

test('origin preflight rejects missing buckets, ambiguous HTTP errors, redirects and mixed-up responses', async t => {
  const s = service(t);
  const explicit = await s.checkOrigin(url => reply(url, null, { status: 404, headers: { 'x-amz-error-code': 'NoSuchKey' } }));
  assert(explicit.files.every(f => f.status === 'vacant'));
  for (const respond of [
    url => reply(url, null, { status: 404 }),
    url => reply(url, '<html>not found</html>', { status: 404 }),
    url => reply(url, noKey.replace('NoSuchKey', 'NoSuchBucket'), { status: 404 }),
    url => reply(url, noKey, { status: 404, headers: { 'x-amz-error-code': 'NoSuchBucket' } }),
    url => reply(url, noKey, { status: 404, headers: { 'content-length': '1' } }),
    url => reply(url, noKey.replace('Absent', 'x'.repeat(16384)), { status: 404 }),
    url => reply(url + '?wrong', noKey, { status: 404 }),
    url => Object.defineProperty(reply(url, noKey, { status: 404 }), 'redirected', { value: true }),
    url => reply(url, null),
    ...[206, 302, 403, 500].map(status => url => reply(url, 'private response', { status })),
  ]) {
    await assert.rejects(s.checkOrigin(respond), /Unconfirmed R2 vacancy|R2 read failed|R2 response/);
  }
  assert.deepEqual(s.writes, []);
});

test('origin preflight fails closed on size, byte, encoding and transport errors without leaking details', async t => {
  const s = service(t);
  const data = url => readFileSync(join(s.dir, new URL(url).pathname.split('/').at(-1)));
  for (const respond of [
    url => reply(url, Buffer.alloc(data(url).length)),
    url => reply(url, data(url).subarray(1)),
    url => reply(url, Buffer.concat([data(url), Buffer.from('extra')])),
    url => reply(url, data(url), { headers: { 'content-encoding': 'gzip' } }),
    url => reply(url, data(url), { headers: { 'content-range': 'bytes 0-4/5' } }),
    url => reply(url, data(url), { headers: { 'content-length': 'invalid' } }),
    url => reply(url, new ReadableStream({ start(controller) { controller.error(Error('private details')); } })),
    () => { throw Error('private details'); },
  ]) {
    await assert.rejects(s.checkOrigin(respond), error => {
      assert.match(error.message, /Conflicting R2|Oversized R2|R2 encoding|R2 request or body read/);
      assert.doesNotMatch(error.message, /private details/);
      return true;
    });
  }
  assert.deepEqual(s.writes, []);
});

test('GitHub checks pinned notes offline and refuses local edits before execution', async t => {
  const { root } = fixture(t);
  const args = [tag, '--github', '--commit', commit];
  const git = argv => {
    assert.deepEqual(argv, ['show', commit + ':docs/releases/' + tag + '.md']);
    return notes;
  };
  const offline = { root, git, request: denied, env: new Proxy({}, { get: denied }) };
  const path = join(root, 'docs', 'releases', tag + '.md');
  writeFileSync(path, notes.replaceAll('\n', '\r\n'));
  assert.equal((await publish(args, offline)).mode, 'dry-run');
  writeFileSync(path, 'Unreviewed change.\n');
  for (const suffix of [[], ['--execute']]) {
    await assert.rejects(publish([...args, ...suffix], offline), /notes differ from the reviewed commit/);
  }
});

test('refuses malformed, inconsistent or extra inputs before any external operation', async t => {
  const { root, dir, stage, assets } = fixture(t);
  const offline = { root, request: denied, git: denied, env: new Proxy({}, { get: denied }) };
  const run = () => publish([...both, ...execute], offline);
  for (const patch of [{ tag: 'v0.2.0' }, { version: '0.2.0' }, { prerelease: true }, { prerelease: undefined },
    { macos_notarized: 'false' }, { macos_notarized: undefined }, { commit: 'abc' },
    { assets: [assets[1], assets[1], assets[2]] }]) {
    stage(patch);
    await assert.rejects(run(), /Invalid stable release|manifest/);
  }
  stage();
  writeFileSync(join(dir, assets[0].name), 'changed');
  await assert.rejects(run(), /SHA256SUMS/);
  writeFileSync(join(dir, 'unexpected'), 'extra');
  await assert.rejects(run(), /exactly three/);
});

test('only resumes a stable draft with the exact release title', async t => {
  const s = service(t);
  s.release = {
    id: 33, tag_name: tag, target_commitish: commit, name: 'Anon Desktop Signer preview',
    draft: true, prerelease: false, published_at: null, body: notes,
  };
  await assert.rejects(s.run(), /draft for a stable release/);
  assert.deepEqual(s.writes, []);
  s.release.name = title;
  s.release.prerelease = true;
  await assert.rejects(s.run(), /draft for a stable release/);
  assert.deepEqual(s.writes, []);
  s.release.prerelease = false;
  await s.run([tag, '--github']);
  assert.equal(s.github.size, 5);
  assert.equal(s.writes.length, 5);
  assert(s.writes.every(path => path.endsWith('/releases/33/assets')));
  s.writes.length = 0;
  await s.run([tag, '--github']);
  assert.deepEqual(s.writes, []);
});

test('resumes an interrupted draft, verifies R2 writes and skips identical retries', async t => {
  const s = service(t);
  s.interrupt = true;
  await assert.rejects(s.run(), /503/);
  assert.equal(s.github.size, 2);
  assert.equal(s.r2.size, 0);
  s.interrupt = false;
  await s.run();
  assert.equal(s.github.size, 5);
  assert.equal(s.r2.size, 5);
  assert.equal([...s.r2.keys()].at(-1), 'release.json');
  s.writes.length = 0;
  s.release.body = notes.replaceAll('\n', '\r\n');
  await s.run();
  assert.deepEqual(s.writes, []);
  s.github.get('release.json').digest = 'sha256:' + 'f'.repeat(64);
  await assert.rejects(s.run(), /conflicting GitHub asset/);
  s.release.draft = false;
  await assert.rejects(s.run(), /draft for a stable release/);
  assert.deepEqual(s.writes, []);
});

test('preflights both targets and refuses moved tags and storage conflicts', async t => {
  const s = service(t);
  s.remote = 'c'.repeat(40);
  await assert.rejects(s.run(), /GitHub tag/);
  await assert.rejects(publish([tag, ...cdn, ...execute], { root: s.root, request: denied, git: () => s.remote }), /Local tag/);
  s.remote = commit;
  s.r2.set('release.json', Buffer.from('bad'));
  await assert.rejects(s.run(), /Conflicting R2/);
  assert.deepEqual(s.writes, []);
});

test('R2 accepts concurrent creation only if the downloaded bytes match', async t => {
  const same = service(t);
  same.race = 'same';
  await same.run([tag, ...cdn]);
  assert.equal(same.r2.size, 5);
  assert(!same.release);
  const different = service(t);
  different.race = 'different';
  await assert.rejects(different.run([tag, ...cdn]), /Conflicting R2|Oversized R2/);
  assert.equal(different.writes.length, 1);
});

test('a changed GitHub draft or tag stops CDN writes after both uploads and no-op retries', async t => {
  for (const [change, error] of [
    [s => { s.remote = 'd'.repeat(40); }, /GitHub tag/],
    [s => { s.annotated = 'e'.repeat(40); }, /GitHub tag changed/],
    [s => { s.release.draft = false; }, /draft for a stable release/],
    [s => { s.release.prerelease = true; }, /draft for a stable release/],
    [s => { s.release.name = 'Changed title'; }, /draft for a stable release/],
    [s => { s.release.body = 'different notes'; }, /draft for a stable release/],
    [s => { s.release.id = 44; }, /draft for a stable release/],
    [s => s.github.delete('release.json'), /Incomplete GitHub upload/],
    [s => { s.github.get('SHA256SUMS').digest = 'sha256:' + 'e'.repeat(64); }, /conflicting GitHub asset/],
    [s => s.github.set('extra', { name: 'extra' }), /asset inventory/],
  ]) {
    for (const retry of [false, true]) {
      const s = service(t);
      if (retry) {
        await s.run([tag, '--github']);
        s.writes.length = 0;
        s.afterPreflight = () => change(s);
      } else {
        s.afterUpload = () => change(s);
      }
      await assert.rejects(s.run(), error);
      assert.equal(s.r2.size, 0);
      if (retry) assert.deepEqual(s.writes, []);
    }
  }
});

test('R2 verification rejects transparent decoding and inconsistent lengths before trusting bytes', async t => {
  for (const headers of [{ 'content-encoding': 'gzip' }, { 'content-length': '1' }, { 'content-length': 'invalid' }]) {
    const s = service(t);
    // Identical decoded bytes still cannot prove the underlying stored object.
    s.r2.set('release.json', readFileSync(join(s.dir, 'release.json')));
    s.r2Headers = () => headers;
    await assert.rejects(s.run(), /R2 encoding or length/);
    assert.deepEqual(s.writes, []);
  }
  const s = service(t);
  s.r2Headers = () => ({ 'content-encoding': 'br' });
  await assert.rejects(s.run([tag, ...cdn]), /R2 encoding or length/);
  assert.equal(s.writes.length, 1);
  s.r2Headers = data => ({ 'content-encoding': 'Identity', 'content-length': String(data.length) });
  await s.run([tag, ...cdn]);
  assert.equal(s.r2.size, 5);
});

test('a symlink to the CLI cannot silently skip validation', { skip: process.platform === 'win32' }, t => {
  const { root } = fixture(t);
  const link = join(root, 'release.mjs');
  symlinkSync(new URL('./publish-release.mjs', import.meta.url), link);
  const run = spawnSync(process.execPath, [link, 'invalid-tag', '--github'], { env: {}, encoding: 'utf8' });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /Expected one vX.Y.Z tag/);
});

test('a missing previously verified archive blocks the final R2 manifest', async t => {
  const s = service(t);
  const { name } = s.assets[0];
  s.r2.set(name, readFileSync(join(s.dir, name)));
  s.afterPreflight = () => s.r2.delete(name);
  await assert.rejects(s.run([tag, ...cdn]), /Missing R2 object/);
  assert(!s.r2.has('release.json'));
});
