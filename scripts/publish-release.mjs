#!/usr/bin/env node
// Stage a stable release as an unpublished GitHub draft or versioned CDN files. Dry runs perform local validation only.
// No tag creation, public GitHub release, catalog update or overwrite operation.
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const REPO = 'anondotinc/desktop-signer';
const ROOT = fileURLToPath(new URL('../', import.meta.url));
const USAGE = 'node scripts/publish-release.mjs vX.Y.Z [--commit SHA] [--dir PATH] [--github] [--cdn --account-id ID --bucket BUCKET --prefix PATH] [--dry-run | --check-origin | --execute]\n' +
  '--check-origin reads only R2 and requires --cdn. Both --check-origin and --execute require --commit with the full 40-digit hexadecimal commit SHA.\n' +
  'For --execute, use --dir target/notarized-releases/vX.Y.Z with the notarized Mac app and device unlock enabled.';
const publishHint = tag => 'For publication, use --dir target/notarized-releases/' + tag + '.';
const sha = data => createHash('sha256').update(data).digest('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
const type = name => name.endsWith('.zip') ? 'application/zip' : name.endsWith('.tar.gz') ? 'application/gzip'
  : name.endsWith('.json') ? 'application/json' : 'text/plain';
class Failure extends Error {}
function check(ok, message) {
  if (!ok) throw new Failure(message);
}

function options(args) {
  const flag = { type: 'boolean' }, text = { type: 'string' };
  const { values: o, positionals, tokens } = parseArgs({
    args, allowPositionals: true, tokens: true,
    options: { github: flag, cdn: flag, execute: flag, 'dry-run': flag, 'check-origin': flag,
      commit: text, dir: text, 'account-id': text, bucket: text, prefix: text },
  });
  const names = tokens.filter(t => t.kind === 'option').map(t => t.name);
  check(new Set(names).size === names.length && [o.execute, o['dry-run'], o['check-origin']].filter(Boolean).length <= 1,
    'Duplicate or conflicting options.');
  const [tag] = positionals;
  check(positionals.length === 1 && /^v(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/.test(tag), 'Expected one vX.Y.Z tag.');
  check(!o.execute || o.github || o.cdn, 'Choose --github and/or --cdn to execute.');
  check(!o.execute || o.commit !== undefined, '--execute requires --commit with the reviewed source SHA.');
  if (o['check-origin']) {
    check(o.cdn && !o.github, '--check-origin requires --cdn alone, without --github.');
    check(o.commit !== undefined, '--check-origin requires --commit with the reviewed source SHA.');
  }
  if (o.commit !== undefined) {
    check(/^[0-9a-f]{40}$/i.test(o.commit), 'Expected a full 40-digit hexadecimal SHA for --commit.');
    o.commit = o.commit.toLowerCase();
  }
  if (o.cdn) {
    check(/^[a-f0-9]{32}$/.test(o['account-id'] ?? ''), 'Specify the R2 --account-id.');
    check(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(o.bucket ?? ''), 'Specify the R2 --bucket.');
    check(o.prefix?.split('/').every(p => /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(p)), 'Specify a safe relative --prefix.');
  } else {
    check(!names.some(n => ['bucket', 'prefix', 'account-id'].includes(n)), 'CDN options require --cdn.');
  }
  return { ...o, tag };
}

export function loadReleaseFiles(dir, tag) {
  const names = ['macos-universal.zip', 'windows-x86_64.zip', 'linux-x86_64.tar.gz']
    .map(suffix => 'anon-desktop-signer-' + tag + '-' + suffix);
  // Read once. Bytes checked here are the bytes passed to both uploaders.
  const expected = [...names, 'SHA256SUMS', 'release.json'];
  check(lstatSync(dir).isDirectory(), 'Release directory must not be a link.');
  const entries = readdirSync(dir, { withFileTypes: true });
  check(entries.length === expected.length && entries.every(e => e.isFile() && expected.includes(e.name)),
    'Expected exactly three native archives, SHA256SUMS and release.json as regular files.');
  const files = expected.map(name => {
    const data = readFileSync(join(dir, name));
    check(data.length, 'Empty release file: ' + name);
    return { name, data, size: data.length, sha256: sha(data) };
  });
  const sums = files.find(f => f.name === 'SHA256SUMS').data.toString();
  const lines = files.filter(f => f.name !== 'SHA256SUMS').map(f => f.sha256 + '  ' + f.name);
  check(sums.endsWith('\n') && sums.slice(0, -1).split('\n').sort().join('\n') === lines.sort().join('\n'),
    'SHA256SUMS must match all three archives and release.json exactly.');
  const manifest = JSON.parse(files.find(f => f.name === 'release.json').data.toString());
  check(manifest.tag === tag && manifest.version === tag.slice(1) && manifest.prerelease === false &&
    /^[0-9a-f]{40}$/.test(manifest.commit) && typeof manifest.commit === 'string', 'Invalid stable release manifest.');
  check(typeof manifest.macos_notarized === 'boolean' && manifest.macos_device_unlock === manifest.macos_notarized,
    'Invalid stable release manifest. Expected matching boolean macos_notarized and macos_device_unlock values. ' + publishHint(tag));
  check(Array.isArray(manifest.assets) && manifest.assets.length === names.length &&
    files.slice(0, 3).every(f => manifest.assets.some(a => a.name === f.name && a.size === f.size && a.sha256 === f.sha256)),
    'Release manifest does not match the archives.');
  return { files, commit: manifest.commit, macReady: manifest.macos_notarized && manifest.macos_device_unlock };
}

// Peel annotated tags. A branch of the same name is never sufficient.
export async function verifyGitHubTag(api, tag, commit) {
  const ref = await api('/git/ref/tags/' + tag);
  check(ref.ref === 'refs/tags/' + tag, 'Missing GitHub tag.');
  let object = ref.object;
  for (let i = 0; i < 8 && object.type === 'tag'; i++) {
    check(/^[a-f0-9]{40}$/.test(object.sha), 'Invalid GitHub tag object.');
    object = (await api('/git/tags/' + object.sha)).object;
  }
  check(object.type === 'commit' && object.sha === commit, 'GitHub tag does not match the manifest commit.');
  return ref.object.sha;
}

async function githubPlan({ tag, commit, files, notes }, token, send) {
  const api = async (path, data, file) => {
    const host = file ? 'uploads.github.com' : 'api.github.com';
    const res = await send('https://' + host + '/repos/' + REPO + path, {
      method: data ? 'POST' : 'GET', body: data,
      headers: { authorization: 'Bearer ' + token, accept: 'application/vnd.github+json',
        'content-type': file ? type(file.name) : 'application/json', 'user-agent': 'anon-desktop-signer-release' },
    });
    check(res.status === (data ? 201 : 200), 'GitHub request failed (HTTP ' + res.status + '). No asset will be overwritten.');
    return res.json();
  };
  const verifyTag = () => verifyGitHubTag(api, tag, commit);
  const originalTag = await verifyTag();
  const title = 'Anon Desktop Signer ' + tag;
  const draft = (r, id = r.id) => {
    check(r.draft === true && r.published_at == null && r.prerelease === false && r.tag_name === tag && r.name === title
      && Number.isSafeInteger(r.id) && r.id === id && r.body?.replaceAll('\r\n', '\n').trimEnd() === notes.trimEnd(),
    'Expected a matching draft for a stable release. Refusing to modify this release.');
    return r;
  };
  // Listing with push access includes drafts, unlike the published-tag lookup.
  let release;
  for (let page = 1; ; page++) {
    const list = await api('/releases?per_page=100&page=' + page);
    for (const r of list.filter(r => r.tag_name === tag)) {
      check(!release, 'More than one release for this tag.');
      release = draft(r);
    }
    if (list.length < 100) break;
  }
  function verifyAsset(asset, file) {
    check(file && asset.name === file.name && asset.state === 'uploaded' && asset.size === file.size &&
      asset.digest === 'sha256:' + file.sha256, 'Unexpected or conflicting GitHub asset.');
  }
  async function inventory(id) {
    // All five files fit in one page. Reject duplicates and any extra assets.
    const uploaded = new Set();
    const assets = await api('/releases/' + id + '/assets?per_page=100');
    check(Array.isArray(assets) && assets.length <= files.length, 'Unexpected GitHub asset inventory.');
    for (const asset of assets) {
      verifyAsset(asset, files.find(f => f.name === asset.name && !uploaded.has(f.name)));
      uploaded.add(asset.name);
    }
    return uploaded;
  }
  const uploaded = release ? await inventory(release.id) : new Set();
  return async () => {
    release ??= draft(await api('/releases', JSON.stringify({
      tag_name: tag, target_commitish: commit, name: title,
      draft: true, prerelease: false, body: notes,
    })));
    const path = '/releases/' + release.id;
    for (const file of files) {
      if (uploaded.has(file.name)) continue;
      draft(await api(path), release.id); // Stop if the draft was published during this run.
      verifyAsset(await api(path + '/assets?name=' + file.name, file.data, file), file);
    }
    // Recheck after the last write, even on retries that skipped every asset.
    // Neither the preflight nor individual POST receipts prove the final state.
    check(await verifyTag() === originalTag, 'GitHub tag changed during upload.');
    draft(await api(path), release.id);
    check((await inventory(release.id)).size === files.length, 'Incomplete GitHub upload.');
  };
}

// A 404 can also mean NoSuchBucket or a proxy error. Accept only an explicit
// S3 NoSuchKey response. Keep the error body bounded and out of all logs.
export async function confirmVacancy(res, file, length) {
  const message = 'Unconfirmed R2 vacancy (HTTP 404): ' + file.name;
  const code = res.headers.get('x-amz-error-code');
  check(code === null || code === 'NoSuchKey', message);
  check(length === null || Number(length) <= 16_384, message);
  const chunks = [];
  let size = 0;
  for await (const part of res.body ?? []) {
    size += part.byteLength;
    check(size <= 16_384, message);
    chunks.push(part);
  }
  check(length === null || Number(length) === size, message);
  const xml = Buffer.concat(chunks).toString('utf8').trim();
  if (!xml && code === 'NoSuchKey') return;
  check(/^(?:<\?xml[^>]*>\s*)?<Error(?:\s+xmlns="[^"]*")?>\s*<Code>NoSuchKey<\/Code>/.test(xml) &&
    xml.endsWith('</Error>') && xml.match(/<Code>/g)?.length === 1, message);
}

// Fixed Cloudflare R2 origin. Bucket, path segments and filenames are restricted
// to URI-safe characters above, so the exact transmitted path is signed.
export function r2Requests({ account, bucket, prefix }, id, secret, send) {
  const host = account + '.r2.cloudflarestorage.com';
  return async (method, file, { etag, cacheControl } = {}) => {
    const path = '/' + [bucket, prefix, file.name].join('/');
    const stamp = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
    const day = stamp.slice(0, 8), scope = day + '/auto/s3/aws4_request';
    const put = method === 'PUT';
    const hash = put ? file.sha256 : sha('');
    const headers = { host, 'x-amz-date': stamp, 'x-amz-content-sha256': hash };
    if (put) {
      headers['content-type'] = type(file.name);
      if (etag === undefined) headers['if-none-match'] = '*';
      else headers['if-match'] = etag;
      if (cacheControl !== undefined) headers['cache-control'] = cacheControl;
    } else headers['accept-encoding'] = 'identity';
    const names = Object.keys(headers).sort(), signed = names.join(';');
    const canonical = names.map(k => k + ':' + headers[k] + '\n').join('');
    const digest = sha([method, path, '', canonical, signed, hash].join('\n'));
    const key = [day, 'auto', 's3', 'aws4_request'].reduce(hmac, 'AWS4' + secret);
    const signature = hmac(key, ['AWS4-HMAC-SHA256', stamp, scope, digest].join('\n')).toString('hex');
    headers.authorization = 'AWS4-HMAC-SHA256 Credential=' + id + '/' + scope +
      ', SignedHeaders=' + signed + ', Signature=' + signature;
    const url = 'https://' + host + path;
    const res = await send(url, { method, headers, body: put ? file.data : undefined });
    if (res.redirected !== false || res.url !== url) {
      await res.body?.cancel();
      throw new Failure('Unexpected R2 response URL or redirect: ' + file.name);
    }
    return res;
  };
}

async function cdnPlan({ tag, files, bucket, prefix, 'account-id': account }, id, secret, send) {
  const request = r2Requests({ account, bucket, prefix: prefix + '/' + tag }, id, secret, send);
  async function inspect(file) {
    const res = await request('GET', file);
    try {
      check(res.status === 200 || res.status === 404, 'R2 read failed (HTTP ' + res.status + '): ' + file.name);
      // Fetch can transparently decompress a response. Verify the stored bytes,
      // never a different representation that happens to decode to the same file.
      const encoding = res.headers.get('content-encoding');
      const length = res.headers.get('content-length');
      check((encoding === null || encoding.toLowerCase() === 'identity') && !res.headers.has('content-range') &&
        (length === null || /^\d+$/.test(length)), 'Unexpected R2 encoding or length: ' + file.name);
      if (res.status === 404) {
        await confirmVacancy(res, file, length);
        return false;
      }
      check(length === null || Number(length) === file.size, 'Unexpected R2 encoding or length: ' + file.name);
      check(res.body, 'Missing R2 response body: ' + file.name);
      const hash = createHash('sha256');
      let size = 0;
      for await (const part of res.body) {
        size += part.byteLength;
        check(size <= file.size, 'Oversized R2 object: ' + file.name);
        hash.update(part);
      }
      check(size === file.size && hash.digest('hex') === file.sha256, 'Conflicting R2 object: ' + file.name);
      return true;
    } finally {
      if (res.body && !res.bodyUsed) await res.body.cancel();
    }
  }
  async function present(file) {
    try {
      return await inspect(file);
    } catch (error) {
      if (error instanceof Failure) throw error;
      throw new Failure('R2 request or body read failed: ' + file.name);
    }
  }
  const missing = new Set();
  for (const file of files) if (!await present(file)) missing.add(file);
  const put = async file => {
    if (!missing.has(file)) return;
    const res = await request('PUT', file);
    await res.body?.cancel();
    if ([409, 412].includes(res.status)) {
      check(await present(file), 'Missing R2 object after concurrent upload: ' + file.name);
    } else {
      check([200, 201, 204].includes(res.status), 'R2 upload failed (HTTP ' + res.status + ').');
      check(await present(file), 'Missing R2 object after upload: ' + file.name);
    }
  };
  async function upload() {
    const manifest = files.find(file => file.name === 'release.json');
    const payload = files.filter(file => file !== manifest);
    for (const file of payload) await put(file);
    // Recheck even skipped objects before making the manifest available.
    for (const file of payload) check(await present(file), 'Missing R2 object: ' + file.name);
    await put(manifest);
    check(await present(manifest), 'Missing R2 manifest.');
  }
  return { missing, upload };
}

export async function publish(args, {
  root = ROOT, env = process.env, request = globalThis.fetch,
  git = argv => execFileSync('git', argv, {
    cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    // Reading notes in a partial clone must never make an offline check fetch objects.
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1' },
  }),
} = {}) {
  const o = options(args);
  const dir = o.dir ? resolve(o.dir) : join(root, 'target', 'releases', o.tag);
  const { files, commit, macReady } = loadReleaseFiles(dir, o.tag);
  check(o.commit === undefined || o.commit === commit, 'Candidate manifest does not match --commit.');
  check(!o.execute || macReady,
    'Publishing requires a notarized Mac app with device unlock enabled. ' + publishHint(o.tag));
  const notesPath = 'docs/releases/' + o.tag + '.md';
  let notes;
  if (o.github) {
    check(lstatSync(join(root, notesPath)).isFile(), 'Expected regular release notes.');
    notes = readFileSync(join(root, notesPath), 'utf8').replaceAll('\r\n', '\n');
    check(notes.trim(), 'Release notes are empty.');
    if (o.commit) {
      const source = git(['show', commit + ':' + notesPath]).replaceAll('\r\n', '\n');
      check(source === notes, 'Release notes differ from the reviewed commit.');
    }
  }
  const checkOrigin = o['check-origin'];
  let missing;
  if (o.execute || checkOrigin) {
    if (o.execute && o.cdn) check(git(['rev-parse', '--verify', 'refs/tags/' + o.tag + '^{commit}']).trim() === commit,
      'Local tag does not match the manifest commit.');
    const token = o.github && (env.GH_TOKEN || env.GITHUB_TOKEN);
    const id = o.cdn && env.ANON_RELEASE_R2_ACCESS_KEY_ID, secret = o.cdn && env.ANON_RELEASE_R2_SECRET_ACCESS_KEY;
    check(!o.github || token, 'GitHub token required.');
    check(!o.cdn || (id && secret), 'Dedicated release R2 credentials required.');
    const send = (url, init) => {
      check(!checkOrigin || (init.method === 'GET' && init.body === undefined), 'Only GET is allowed during --check-origin.');
      return request(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(300_000) });
    };
    const spec = { ...o, files, commit, notes };
    // Finish both conflict checks before the first write to either destination.
    const github = o.github && await githubPlan(spec, token, send);
    const cdn = o.cdn && await cdnPlan(spec, id, secret, send);
    if (checkOrigin) missing = cdn.missing;
    if (o.execute) {
      if (github) await github();
      if (cdn) await cdn.upload();
    }
  }
  return {
    mode: o.execute ? 'executed' : checkOrigin ? 'check-origin' : 'dry-run', tag: o.tag, commit,
    githubDraft: o.github ? REPO : null, cdn: o.cdn ? [o.bucket, o.prefix, o.tag].join('/') : null,
    files: files.map(file => {
      const { name, size, sha256 } = file;
      const entry = { name, size, sha256 };
      if (checkOrigin) entry.status = missing.has(file) ? 'vacant' : 'identical';
      return entry;
    }),
  };
}

// Older Node 22 releases lack import.meta.main. Resolve symlinks such
// as macOS /var -> /private/var before comparing the entry point.
if (import.meta.main ?? (process.argv[1] && existsSync(process.argv[1]) &&
    realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))) {
  if (process.argv.length === 3 && process.argv[2] === '--help') console.log(USAGE);
  else try {
    console.log(JSON.stringify(await publish(process.argv.slice(2)), null, 2));
  } catch (error) {
    // Never echo response bodies, credentials or raw transport exceptions.
    console.error(error instanceof Failure ? error.message : 'Release check failed. Check arguments, files, Git references and connectivity.');
    console.error(USAGE);
    process.exitCode = 1;
  }
}
