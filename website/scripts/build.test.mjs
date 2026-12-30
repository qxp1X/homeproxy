import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build, checkHtml, compareShape } from './build.mjs';
import { formatSize, resolveLicense, resolveRelease } from './lib/release.mjs';
import { czechNbsp, inline } from './lib/render.mjs';
import { pickLanguage } from './preview.mjs';
import { compareRelease } from './release.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const site = JSON.parse(await readFile(path.join(root, 'site.json'), 'utf8'));
const licenses = JSON.parse(await readFile(path.join(root, 'src/licenses.json'), 'utf8'));
const release = {
  version: '9.8.7',
  files: {
    windows: { name: 'HomeProxy-Setup-x64.exe', bytes: 3_055_571, sha256: 'a'.repeat(64) },
    ubuntu: { name: 'HomeProxy-Ubuntu-amd64.tar.gz', bytes: 4_028_820, sha256: 'b'.repeat(64) },
  },
};
const temp = await mkdtemp(path.join(os.tmpdir(), 'homeproxy-site-test-'));
after(() => rm(temp, { recursive: true, force: true }));
const quiet = () => {};

// Fixtures do not depend on what site.json currently has configured.
const placeholder = structuredClone(site);
placeholder.donate.enabled = true;
placeholder.donate.url = null;
placeholder.license = { name: null, url: null };
const ready = structuredClone(site);
ready.donate.url = 'https://example.org/donate';
ready.license = { name: 'MIT', url: 'https://github.com/qxp1X/homeproxy/blob/main/LICENSE' };

test('preview build renders both locales from one template with SEO links', async () => {
  const out = path.join(temp, 'preview');
  const report = await build({ root, out, release, log: quiet, site: placeholder });
  for (const lang of ['cs', 'en']) {
    const page = await readFile(path.join(out, lang, 'index.html'), 'utf8');
    assert.match(page, new RegExp(`<html lang="${lang}">`));
    assert.match(page, new RegExp(`<link rel="canonical" href="https://homeproxy.thetasigma.io/${lang}/">`));
    assert.match(page, /hreflang="x-default" href="https:\/\/homeproxy.thetasigma.io\/en\/"/);
    assert.match(page, /og:image" content="https:\/\/homeproxy.thetasigma.io\/assets\/og-/);
    assert.equal(page.split('href="https://github.com/qxp1X/homeproxy/releases/download/v9.8.7/HomeProxy-Setup-x64.exe"').length - 1, 2);
    assert.equal(page.split('href="https://github.com/qxp1X/homeproxy/releases/download/v9.8.7/HomeProxy-Ubuntu-amd64.tar.gz"').length - 1, 2);
    assert.deepEqual(checkHtml(page, lang), []);
  }
  assert.ok(report.js.raw < 5 * 1024, 'JS budget');
  assert.ok(report.firstViewTransfer.cs < 150 * 1024, 'first view budget');
  assert.equal(report.warnings.length, 2, 'donate + license placeholders are reported');
  assert.match(await readFile(path.join(out, 'sitemap.xml'), 'utf8'), /hreflang="cs"/);
});

test('header keeps one row: inline links for wide screens, the same links in a no-JS menu', async () => {
  const out = path.join(temp, 'header');
  await build({ root, out, release, log: quiet, site: placeholder });
  for (const lang of ['cs', 'en']) {
    const page = await readFile(path.join(out, lang, 'index.html'), 'utf8');
    const inlineNav = /<nav class="site-nav"[^>]*>([\s\S]*?)<\/nav>/.exec(page)[1];
    const menu = /<details class="nav-menu" data-menu>([\s\S]*?)<\/details>/.exec(page)[1];
    const anchors = html => [...html.matchAll(/<a href="(#[a-z-]+)"/g)].map(m => m[1]);
    assert.deepEqual(anchors(inlineNav), ['#screens', '#features', '#how', '#download', '#faq']);
    assert.deepEqual(anchors(menu), anchors(inlineNav));
    assert.match(menu, /<summary class="icon-link" aria-label="[^"]+">/);
    assert.match(menu, new RegExp(`href="${site.repo}"`));
    assert.match(page, /<section class="section audience" id="audience" aria-labelledby="audience-title">/);
    assert.equal((page.match(/class="kicker"/g) || []).length, 5, 'kickers on audience, screens, features, how, download');
    assert.ok(page.indexOf('class="hero-art"') < page.indexOf('class="hero-actions"'), 'diagram comes before the downloads on narrow screens');
  }
});

test('production build refuses placeholders', async () => {
  await assert.rejects(build({ root, out: path.join(temp, 'refused'), release, production: true, log: quiet, site: placeholder }), /donate\.url is null[\s\S]*license/);
});

test('production build passes once donate and license are configured', async () => {
  const out = path.join(temp, 'production');
  const report = await build({ root, out, release, production: true, log: quiet, site: ready });
  assert.equal(report.blockers.length, 0);
  const page = await readFile(path.join(out, 'cs', 'index.html'), 'utf8');
  assert.doesNotMatch(page, /data-placeholder/);
  assert.match(page, /href="https:\/\/example.org\/donate"/);
  assert.match(page, /licencí MIT/);
});

test('donate section can be switched off for production', async () => {
  const off = structuredClone(ready);
  off.donate.enabled = false;
  off.donate.url = null;
  const out = path.join(temp, 'no-donate');
  await build({ root, out, release, production: true, log: quiet, site: off });
  const page = await readFile(path.join(out, 'en', 'index.html'), 'utf8');
  assert.doesNotMatch(page, /id="support"/);
  assert.doesNotMatch(page, /href="#support"/);
});

test('extra donate buttons render only with a URL and for their locales', async () => {
  const more = structuredClone(ready);
  more.donate.more = [
    { id: 'github-sponsors', url: 'https://github.com/sponsors/qxp1X', label: { cs: 'GitHub Sponsors', en: 'GitHub Sponsors' }, locales: ['cs', 'en'] },
    { id: 'ko-fi', url: 'https://ko-fi.com/example', label: { cs: 'Ko-fi', en: 'Ko-fi' }, locales: ['en'] },
    { id: 'unset', url: null, label: { cs: 'UnsetButtonCs', en: 'UnsetButtonEn' } },
  ];
  const out = path.join(temp, 'more');
  await build({ root, out, release, production: true, log: quiet, site: more });
  const cs = await readFile(path.join(out, 'cs', 'index.html'), 'utf8');
  const en = await readFile(path.join(out, 'en', 'index.html'), 'utf8');
  assert.match(cs, /github.com\/sponsors/);
  assert.doesNotMatch(cs, /ko-fi/);
  assert.match(en, /ko-fi.com\/example/);
  assert.doesNotMatch(en, /UnsetButtonEn/);
});

test('copy markup escapes HTML and only allows https or in-page links', () => {
  assert.equal(String(inline('<b>x</b> **y** `z`')), '&lt;b&gt;x&lt;/b&gt; <strong>y</strong> <code>z</code>');
  assert.equal(String(inline('[a](#faq)')), '<a href="#faq">a</a>');
  assert.throws(() => inline('[a](javascript:alert(1))'));
  assert.throws(() => inline('[a](http://example.org)'));
  assert.throws(() => inline('{nope}'));
});

test('dictionary shape check reports missing keys and mismatched ids', () => {
  assert.deepEqual(compareShape({ a: 1, b: [{ id: 'x' }] }, { a: 2, b: [{ id: 'x' }] }), []);
  assert.equal(compareShape({ a: 1 }, {}).length, 1);
  assert.equal(compareShape({ b: [{ id: 'x' }] }, { b: [{ id: 'y' }] }).length, 1);
});

test('HTML checks catch CSP and id problems', () => {
  const base = '<!doctype html>\n<html lang="en">';
  assert.equal(checkHtml(`${base}<p id="a"></p><p id="a"></p>`, 't').length, 1);
  assert.equal(checkHtml(`${base}<p style="x"></p>`, 't').length, 1);
  assert.equal(checkHtml(`${base}<script>1</script>`, 't').length, 1);
  assert.equal(checkHtml(`${base}<a href="#missing">x</a>`, 't').length, 1);
});

test('preview server language choice mirrors the nginx rules', () => {
  assert.equal(pickLanguage('', 'cs-CZ,cs;q=0.9'), 'cs');
  assert.equal(pickLanguage('', 'sk'), 'cs');
  assert.equal(pickLanguage('', 'en-US,cs;q=0.5'), 'en');
  assert.equal(pickLanguage('', 'de-DE,cs;q=0.8'), 'cs');
  assert.equal(pickLanguage('', 'de'), 'en');
  assert.equal(pickLanguage('', ''), 'en');
  assert.equal(pickLanguage('lang=en', 'cs'), 'en');
  assert.equal(pickLanguage('a=1; lang=cs', 'en'), 'cs');
  assert.equal(pickLanguage('lang=xx', 'cs'), 'cs');
});

test('license label, not the SPDX id, is shown in the FAQ and footer', async () => {
  const labelled = structuredClone(ready);
  labelled.license = 'Apache-2.0';
  const out = path.join(temp, 'license');
  await build({ root, out, release, production: true, log: quiet, site: labelled });
  const cs = await readFile(path.join(out, 'cs', 'index.html'), 'utf8');
  const en = await readFile(path.join(out, 'en', 'index.html'), 'utf8');
  assert.match(cs, /licencí Apache 2\.0/);
  assert.match(cs, />Licence Apache 2\.0</);
  assert.match(en, /under the Apache 2\.0 license/);
  assert.match(en, />License: Apache 2\.0</);
  assert.doesNotMatch(cs + en, /Apache-2\.0</);
});

test('Czech non-breaking spaces touch text only, never tags, attributes or code', () => {
  const input = '<p title="a b" class="k x">Jdi k domu a v klidu <a href="#a b">s námi</a> <code>a b</code> i</p>';
  assert.equal(czechNbsp(input), '<p title="a b" class="k x">Jdi k domu a v klidu <a href="#a b">s námi</a> <code>a b</code> i</p>');
});

test('version, sizes, checksums and structured data all come from release.json', async () => {
  const out = path.join(temp, 'release');
  await build({ root, out, release, production: true, log: quiet, site: ready });
  for (const [lang, size] of [['cs', '3,1\u00a0MB'], ['en', '3.1\u00a0MB']]) {
    const page = await readFile(path.join(out, lang, 'index.html'), 'utf8');
    assert.ok(page.includes(size), `${lang} installer size`);
    assert.ok(page.includes('a'.repeat(64)) && page.includes('b'.repeat(64)), `${lang} checksums`);
    assert.doesNotMatch(page, /1\.[34]\.\d/, 'no version is written into the copy');
    const data = JSON.parse(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(page)[1]);
    assert.equal(data['@type'], 'SoftwareApplication');
    assert.equal(data.softwareVersion, '9.8.7');
    assert.equal(data.downloadUrl.length, 2);
    assert.equal(data.license, ready.license.url);
  }
});

test('production build refuses a release without final sizes and checksums', async () => {
  const unfilled = structuredClone(release);
  unfilled.files.windows.sha256 = null;
  await assert.rejects(build({ root, out: path.join(temp, 'unfilled'), release: unfilled, production: true, log: quiet, site: ready }), /no size or checksum for windows/);
  const broken = structuredClone(release);
  broken.files.ubuntu.sha256 = 'xyz';
  assert.throws(() => resolveRelease(broken, site.repo), /bad SHA-256 for ubuntu/);
});

test('one line in site.json switches the license everywhere', async () => {
  for (const [id, label] of [['Apache-2.0', 'Apache 2.0'], ['GPL-3.0-or-later', 'GNU GPL 3.0 or later']]) {
    const out = path.join(temp, id);
    await build({ root, out, release, production: true, log: quiet, site: { ...ready, license: id } });
    const page = await readFile(path.join(out, 'en', 'index.html'), 'utf8');
    assert.equal(page.split(`>License: ${label}<`).length - 1, 2, 'hero and footer');
    assert.ok(page.includes(`under the ${label} license`));
    assert.equal(/GPL/.test(page), id.startsWith('GPL'));
  }
  assert.throws(() => resolveLicense('MIT', licenses, site.repo), /Unknown license/);
});

test('source code link is a button in the first section of both locales', async () => {
  const out = path.join(temp, 'source');
  await build({ root, out, release, log: quiet, site: ready });
  for (const lang of ['cs', 'en']) {
    const hero = /<section class="hero"[\s\S]*?<\/section>/.exec(await readFile(path.join(out, lang, 'index.html'), 'utf8'))[0];
    assert.match(hero, /<a class="btn btn-source" href="https:\/\/github\.com\/qxp1X\/homeproxy">/);
    assert.match(hero, /open source/);
  }
});

test('release check catches every way the page and GitHub can disagree', () => {
  const resolved = resolveRelease(release, site.repo);
  const asset = file => ({ name: file.name, size: file.bytes, digest: `sha256:${file.sha256}`, browser_download_url: file.url });
  const live = { tag_name: 'v9.8.7', draft: false, prerelease: false, assets: Object.values(resolved.files).map(asset) };
  assert.deepEqual(compareRelease(resolved, live), []);
  const count = change => { const copy = structuredClone(live); change(copy); return compareRelease(resolved, copy).length; };
  assert.equal(count(r => { r.tag_name = 'v9.8.6'; }), 1);
  assert.equal(count(r => { r.draft = true; }), 1);
  assert.equal(count(r => { r.assets.pop(); }), 1);
  assert.equal(count(r => { r.assets[0].size = 1; }), 1);
  assert.equal(count(r => { r.assets[0].digest = 'sha256:0'; }), 1);
  assert.equal(count(r => { r.assets[0].browser_download_url = 'https://example.org/x.exe'; }), 1);
});

test('file sizes follow the language', () => {
  assert.equal(formatSize(4_028_820, 'cs'), '4,0\u00a0MB');
  assert.equal(formatSize(4_028_820, 'en'), '4.0\u00a0MB');
});
