import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { verifyCdn } from './verify-cdn.mjs';

const tag = 'v0.1.0';
const base = 'https://downloads.anon.inc/desktop-signer/' + tag + '/';
const names = [
  'anon-desktop-signer-v0.1.0-macos-universal.zip',
  'anon-desktop-signer-v0.1.0-windows-x86_64.zip',
  'anon-desktop-signer-v0.1.0-linux-x86_64.tar.gz',
  'SHA256SUMS', 'release.json',
];
const sha = data => createHash('sha256').update(data).digest('hex');

function reply(url, body, { redirected = false, ...init } = {}) {
  return Object.defineProperties(new Response(body, init), { url: { value: url }, redirected: { value: redirected } });
}

// Both the offline publisher result and every HTTPS response live in memory.
function fixture() {
  const data = names.map((_, i) => Buffer.from('payload-' + i));
  const plan = { mode: 'dry-run', tag, commit: 'a'.repeat(40), files:
    names.map((name, i) => ({ name, size: data[i].length, sha256: sha(data[i]) })) };
  const calls = [];
  const run = (respond, args = [tag], timeoutMs) => verifyCdn(args, {
    timeoutMs,
    validate(argv, options) {
      const pin = args.indexOf('--commit');
      assert.deepEqual(argv.slice(3), pin < 0 ? [] : ['--commit', args[pin + 1].toLowerCase()]);
      assert.deepEqual(argv.slice(0, 2), [tag, '--dir']);
      assert(isAbsolute(argv[2]));
      assert.deepEqual(options.env, {});
      assert.throws(options.git);
      assert.throws(options.request);
      return plan;
    },
    request(url, init) {
      calls.push({ url, init });
      const i = names.findIndex(name => base + name === url);
      return respond(url, data[i], i, init);
    },
  });
  return { plan, data, run, calls };
}

test('checks both Mac flags through the real local validator before any public GET', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'signer-verify-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const assets = names.slice(0, 3).map(name => {
    writeFileSync(join(dir, name), name);
    return { name, size: name.length, sha256: sha(name) };
  });
  const stage = (macos_notarized, macos_device_unlock) => {
    const manifest = JSON.stringify({ tag, version: tag.slice(1), commit: 'a'.repeat(40), prerelease: false,
      macos_notarized, macos_device_unlock, assets });
    writeFileSync(join(dir, 'release.json'), manifest);
    const list = [...assets, { name: 'release.json', sha256: sha(manifest) }];
    writeFileSync(join(dir, 'SHA256SUMS'), list.map(f => f.sha256 + '  ' + f.name + '\n').join(''));
  };
  let calls = 0;
  const run = (...args) => verifyCdn([tag, '--dir', dir, ...args], {
    request(url) { calls++; return reply(url, null, { status: 404 }); },
  });
  for (const mode of [[], ['--preflight']]) {
    stage(true);
    await assert.rejects(run(...mode), /macos_device_unlock/);
    stage(true, false);
    await assert.rejects(run(...mode), /macos_device_unlock/);
  }
  assert.equal(calls, 0);
  for (const ready of [true, false]) {
    stage(ready, ready);
    assert.equal((await run('--preflight')).ok, true);
  }
  assert.equal(calls, 10);
});

test('requests only the five exact URLs without credentials and verifies streamed bytes', async () => {
  const { calls, run } = fixture();
  const report = await run((url, data, i) => reply(url, new ReadableStream({
    start(controller) {
      controller.enqueue(data.subarray(0, 3));
      controller.enqueue(data.subarray(3));
      controller.close();
    },
  }), { headers: i % 2 ? {} : { 'content-length': String(data.length), 'content-encoding': 'Identity' } }),
  [tag, '--dir', 'sample release']);
  assert(report.ok && report.mode === 'verify');
  assert.deepEqual(report.files.map(f => f.status), names.map(() => 'verified'));
  assert.deepEqual(calls.map(c => c.url), names.map(name => base + name));
  for (const { init } of calls) {
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    assert.deepEqual(init.headers, { 'accept-encoding': 'identity' });
    assert(init.signal instanceof AbortSignal);
  }
});

test('optional --commit pins the local candidate before any public GET in either mode', async () => {
  for (const mode of [[], ['--preflight']]) {
    const { calls, plan, run } = fixture();
    for (const pin of ['', 'invalid', plan.commit.slice(0, 7), 'b'.repeat(40)]) {
      await assert.rejects(run(null, [tag, ...mode, '--commit', pin]), /Invalid release check/);
    }
    await assert.rejects(run(null, [tag, ...mode, '--commit', plan.commit, '--commit', plan.commit]));
    assert.equal(calls.length, 0);
    const report = await run((url, bytes) => reply(url, bytes), [tag, ...mode, '--commit', plan.commit.toUpperCase()]);
    assert(report.ok);
    assert.equal(report.commit, plan.commit);
    assert.equal(calls.length, 5);
  }
});

test('only a preflight accepts vacancies and checks every remaining file', async () => {
  const respond = (url, bytes, i) => i === 1 ? reply(url, bytes) : reply(url, 'absent', { status: 404 });
  const { run } = fixture();
  const pre = await run(respond, [tag, '--preflight']);
  assert(pre.ok && pre.mode === 'preflight');
  assert.equal(pre.files[0].http, 404);
  assert.deepEqual(pre.files.map(f => f.status), ['vacant', 'verified', 'vacant', 'vacant', 'vacant']);
  const post = await run(respond);
  assert(!post.ok);
  assert.deepEqual(post.files.map(f => f.status), ['missing', 'verified', 'missing', 'missing', 'missing']);
});

test('rejects redirects, wrong response URLs, unknown origins and non-404 errors in preflight', async () => {
  for (const respond of [
    (url, b) => reply(url, b, { redirected: true }),
    (url, b) => reply(url + '?different', b),
    (url, b) => reply(base + 'wrong-file', b),
    (url, b) => reply('', b),
    (url, b) => reply('https://example.invalid/', b, { status: 404 }),
    (url, b) => reply(url, b, { redirected: true, status: 404 }),
    ...[206, 301, 302, 403, 410, 500].map(status => (url, b) => reply(url, b, { status })),
    url => reply(url, null),
  ]) {
    const report = await fixture().run(respond, [tag, '--preflight']);
    assert(!report.ok);
    assert(report.files.every(f => f.status === 'error'));
  }
});

test('rejects changed bytes and swapped files despite the same length in either mode', async () => {
  for (const args of [[tag], [tag, '--preflight']]) {
    const { run, data } = fixture();
    const report = await run((url, bytes, i) => reply(url, i === 0 ? data[1] : bytes), args);
    assert(!report.ok);
    assert.equal(report.files[0].reason, 'SHA-256 mismatch');
    assert.equal(report.files[0].status, 'conflict');
    assert.equal(report.files.at(-1).status, 'verified');
  }
});

test('rejects partial, encoded, malformed and oversized content, cancelling oversized streams', async () => {
  for (const headers of [{ 'content-length': '999' }, { 'content-length': '9x' },
    { 'content-range': 'bytes 0-8/9' }, { 'content-encoding': 'gzip' }]) {
    const report = await fixture().run((url, bytes) => reply(url, bytes, { headers }));
    assert(!report.ok);
    assert(report.files.every(f => f.status !== 'verified'));
  }
  const short = await fixture().run((url, bytes) => reply(url, bytes.subarray(1)));
  assert(!short.ok && short.files.every(f => f.reason === 'Truncated body'));
  let cancelled = 0;
  const big = await fixture().run((url, bytes) => reply(url, new ReadableStream({
    pull(controller) { controller.enqueue(bytes); },
    cancel() { cancelled++; },
  })));
  assert(!big.ok && big.files.every(f => f.reason === 'Oversized body'));
  assert.equal(cancelled, 5);
});

test('timeouts, interrupted streams and transport errors cannot pass or leak private details', async () => {
  const { run } = fixture();
  const report = await run((url, bytes, i, { signal }) => {
    if (!i) return new Promise((_, reject) => {
      const timer = setTimeout(() => reject(Error('simulated delay')), 1000);
      signal.addEventListener('abort', () => { clearTimeout(timer); reject(signal.reason); });
    });
    if (i === 1) throw Error('private information');
    if (i === 2) return reply(url, new ReadableStream({ start(c) { c.error(Error('private information')); } }));
    return reply(url, bytes);
  }, [tag, '--preflight'], 20);
  assert(!report.ok);
  assert.equal(report.files[0].reason, 'Timed out');
  assert.deepEqual(report.files.map(f => f.status), ['error', 'error', 'error', 'verified', 'verified']);
  assert(!JSON.stringify(report).includes('private information'));
});

test('a late 404 cannot be reported as vacant after a timeout', async () => {
  const result = await fixture().run((url, data, i) => i
    ? reply(url, data)
    : new Promise(resolve => setTimeout(() => resolve(reply(url, null, { status: 404 })), 35)),
  [tag, '--preflight'], 10);
  assert(!result.ok);
  assert.equal(result.files[0].reason, 'Timed out');
});

test('refuses bad arguments and incomplete or unexpected plans before any public request', async () => {
  const { calls, run } = fixture();
  for (const args of [[], [tag, '--execute'], [tag, '--prefix', 'elsewhere'], [tag, '--preflight', '--preflight'],
    [tag, '--dir', ''], [tag, '--dir', 'one', '--dir', 'two'], ['v01.2.3'], ['v1.2.3/../other'], [tag, 'other']]) {
    await assert.rejects(run(null, args));
  }
  assert.equal(calls.length, 0);
  for (const mutate of [
    p => p.files.pop(), p => { p.files[1] = p.files[0]; }, p => { p.files[1].name = '../catalog/v1.json'; },
    p => { p.tag = 'v1.0.1'; }, p => { p.mode = 'executed'; }, p => { p.files[0].size = 0; },
    p => { p.files[0].sha256 = 'invalid'; },
  ]) {
    const f = fixture();
    mutate(f.plan);
    await assert.rejects(f.run(null));
    assert.equal(f.calls.length, 0);
  }
});

test('the CLI returns a nonzero status on invalid input without echoing the arguments', () => {
  const cli = fileURLToPath(new URL('./verify-cdn.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [cli, 'fake-private-string', '--execute'], { env: {}, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CDN check failed/);
  assert(!result.stderr.includes('fake-private-string'));
});
