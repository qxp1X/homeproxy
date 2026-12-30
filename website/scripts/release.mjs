// Keeps src/release.json in step with the published GitHub release.
//   node scripts/release.mjs fill    after publishing: take sizes and checksums from the released files
//   node scripts/release.mjs check   before deploying: compare with the live GitHub release
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { setDefaultAutoSelectFamilyAttemptTimeout } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SYSTEMS, resolveLicense, resolveRelease } from './lib/release.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const json = async file => JSON.parse(await readFile(path.join(root, file), 'utf8'));

/** Compares release.json with GitHub's release data; returns a list of problems. */
export function compareRelease(release, latest) {
  const problems = [];
  if (latest.tag_name !== release.tag) problems.push(`latest release is ${latest.tag_name}, expected ${release.tag}`);
  if (latest.draft || latest.prerelease) problems.push('release is a draft or prerelease');
  if (release.missing.length) problems.push(`release.json is not filled in for ${release.missing.join(', ')}`);
  for (const os of SYSTEMS) {
    const file = release.files[os];
    const asset = (latest.assets ?? []).find(({ name }) => name === file.name);
    if (!asset) {
      problems.push(`${file.name} is not in the release`);
      continue;
    }
    if (asset.browser_download_url !== file.url) problems.push(`${file.name}: GitHub serves ${asset.browser_download_url}, page links ${file.url}`);
    if (asset.size !== file.bytes) problems.push(`${file.name}: ${asset.size} B on GitHub, ${file.bytes} B in release.json`);
    if (asset.digest !== `sha256:${file.sha256}`) problems.push(`${file.name}: checksum differs from GitHub`);
  }
  return problems;
}

// Node gives each address only 250 ms by default, which fails on a busy line.
setDefaultAutoSelectFamilyAttemptTimeout(3000);

/** Fetches the whole body; a dropped connection is retried, an HTTP error is an answer. */
async function get(url) {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(url, { headers: { 'User-Agent': 'website-release-check' }, signal: AbortSignal.timeout(60_000) });
      return { ok: response.ok, status: response.status, body: Buffer.from(await response.arrayBuffer()) };
    } catch (error) {
      if (attempt === 3) throw new Error(`${url} could not be reached: ${error.cause?.code ?? error.message}`);
    }
  }
}

const sha256 = body => createHash('sha256').update(body).digest('hex');
const apiUrl = (repo, what) => `https://api.github.com/repos/${new URL(repo).pathname.slice(1)}/releases/${what}`;

async function download(url) {
  const { ok, status, body } = await get(url);
  if (!ok) throw new Error(`${url} answers ${status}`);
  return body;
}

/** Sizes and checksums of the files people will download, cross-checked with SHA256SUMS.txt and GitHub. */
async function fill() {
  const site = await json('site.json');
  const release = await json('src/release.json');
  const { tag, files } = resolveRelease(release, site.repo);
  const published = JSON.parse(await download(apiUrl(site.repo, `tags/${tag}`)));
  const sums = (await download(`${site.repo}/releases/download/${tag}/SHA256SUMS.txt`)).toString().split('\n').map(line => line.trim().split(/\s+\*?/));
  for (const os of SYSTEMS) {
    const { name, url } = files[os];
    const body = await download(url);
    const digest = sha256(body);
    if (!sums.some(([sum, file]) => file === name && sum === digest)) throw new Error(`${name} does not match SHA256SUMS.txt`);
    if (!published.assets.some(asset => asset.name === name && asset.digest === `sha256:${digest}`)) throw new Error(`${name} does not match the checksum on GitHub`);
    release.files[os] = { name, bytes: body.length, sha256: digest };
  }
  const line = os => `    "${os}": { "name": "${release.files[os].name}", "bytes": ${release.files[os].bytes}, "sha256": "${release.files[os].sha256}" }`;
  await writeFile(path.join(root, 'src/release.json'), `{\n  "version": "${release.version}",\n  "files": {\n${SYSTEMS.map(line).join(',\n')}\n  }\n}\n`);
  console.log(`src/release.json filled from the published ${tag}`);
}

async function check() {
  const site = await json('site.json');
  const release = resolveRelease(await json('src/release.json'), site.repo);
  const license = resolveLicense(site.license, await json('src/licenses.json'), site.repo);
  const slug = new URL(site.repo).pathname.slice(1);
  const problems = compareRelease(release, JSON.parse(await download(apiUrl(site.repo, 'latest'))));
  // Every address the page links to, plus the real bytes behind both buttons.
  const pages = [site.repo, site.releases, site.issues, release.page, release.changelog, license.url];
  for (const [url, result] of await Promise.all(pages.map(async url => [url, await get(url)]))) {
    if (!result.ok) problems.push(`${url} answers ${result.status}`);
  }
  for (const file of Object.values(release.files)) {
    const result = await get(file.url);
    if (!result.ok) problems.push(`${file.url} answers ${result.status}`);
    else if (sha256(result.body) !== file.sha256) problems.push(`${file.name}: downloaded file has a different checksum`);
  }
  for (const ref of [release.tag, 'main']) {
    const text = await get(`https://raw.githubusercontent.com/${slug}/${ref}/LICENSE`).then(r => (r.ok ? r.body.toString() : ''));
    if (!text.trimStart().startsWith(license.marker)) problems.push(`LICENSE at ${ref} is not ${license.name}`);
  }
  if (problems.length) throw new Error(`Not ready to deploy:\n  - ${problems.join('\n  - ')}`);
  console.log(`Release ${release.version} matches the site; all links work.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  try {
    if (command === 'fill') await fill();
    else if (command === 'check') await check();
    else throw new Error('Usage: node scripts/release.mjs fill | check');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
