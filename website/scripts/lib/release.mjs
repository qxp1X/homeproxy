// The published release the site points to: src/release.json holds the version,
// file names, sizes and checksums; every link and number on the page comes from it.
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
export const SYSTEMS = ['windows', 'ubuntu'];

/** Adds download URLs; throws on malformed data, reports values still to be filled in. */
export function resolveRelease(release, repo) {
  if (!VERSION_RE.test(release.version)) throw new Error(`release.json: bad version "${release.version}".`);
  const tag = `v${release.version}`;
  const missing = [];
  const files = {};
  for (const os of SYSTEMS) {
    const { name, bytes, sha256 } = release.files[os];
    if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error(`release.json: bad file name for ${os}.`);
    if (bytes !== null && !(Number.isSafeInteger(bytes) && bytes > 0)) throw new Error(`release.json: bad size for ${os}.`);
    if (sha256 !== null && !SHA256_RE.test(sha256)) throw new Error(`release.json: bad SHA-256 for ${os}.`);
    if (bytes === null || sha256 === null) missing.push(os);
    files[os] = { name, bytes, sha256, url: `${repo}/releases/download/${tag}/${name}` };
  }
  return { version: release.version, tag, page: `${repo}/releases/tag/${tag}`, changelog: `${repo}/blob/${tag}/CHANGELOG.md`, files, missing };
}

/** site.json names a license by its SPDX id; its label and LICENSE marker live in licenses.json. */
export function resolveLicense(license, licenses, repo) {
  if (license === null || typeof license === 'object') return license ?? { name: null, url: null };
  if (!Object.hasOwn(licenses, license)) throw new Error(`Unknown license "${license}"; add it to src/licenses.json.`);
  return { name: license, url: `${repo}/blob/main/LICENSE`, ...licenses[license] };
}

export const formatSize = (bytes, lang) => `${new Intl.NumberFormat(lang, { minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(bytes / 1e6)}\u00a0MB`;
