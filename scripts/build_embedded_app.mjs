import { gzipSync, gunzipSync } from 'node:zlib';
import { randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rm, stat, lstat, rename, writeFile } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateNestedResources } from './resource_dependencies.mjs';

const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const [sourceArgument, outputArgument, ...extra] = process.argv.slice(2);
if (!sourceArgument || !outputArgument || extra.length) throw new Error('Usage: node scripts/build_embedded_app.mjs <sourceRoot> <outputRoot>');
const sourceRoot = resolve(sourceArgument);
const outputRoot = resolve(outputArgument);
const inside = (parent, child) => { const path = relative(parent, child); return path !== '' && !path.startsWith(`..${sep}`) && path !== '..' && !path.includes(':') && !path.startsWith(sep); };
const defaultOutput = join(repoRoot, 'desktop', 'OfflineCryptoTool', 'EmbeddedApp');
if (!inside(repoRoot, sourceRoot) || !inside(repoRoot, outputRoot) || sourceRoot === outputRoot || inside(sourceRoot, outputRoot) || inside(outputRoot, sourceRoot)) {
  throw new Error('Source and output must be separate workspace subdirectories; neither may contain the other.');
}
if (outputRoot !== defaultOutput && !inside(join(repoRoot, 'outputs'), outputRoot) && !inside(join(repoRoot, '.tmp'), outputRoot)) {
  throw new Error('Output must be EmbeddedApp or a generated subdirectory of outputs/.tmp.');
}
async function rejectLinks(path) {
  for (let current = path; current !== dirname(repoRoot); current = dirname(current)) {
    try { if ((await lstat(current)).isSymbolicLink()) throw new Error(`Refusing junction/symbolic link: ${current}`); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (current === repoRoot) break;
  }
}
await rejectLinks(sourceRoot);
await rejectLinks(outputRoot);
const marker = '.offline-crypto-generated';
let outputExists = false;
try { await stat(outputRoot); outputExists = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
if (outputExists && outputRoot !== defaultOutput) await stat(join(outputRoot, marker)).catch(() => { throw new Error('Refusing to replace a directory not created by this build tool.'); });

// Historical fixed-CA and obsolete guard file names are excluded defensively.
// Even a stale local worktree must not put them into a formal desktop bundle.
const excludedNames = new Set([
  'browser-verification.png',
  'final-verification.png',
  'cert-issue-ca-config.js',
  'capability-hardening.js',
  'capability-enforcement.js',
]);
const textExtensions = new Set(['.html', '.js', '.css', '.json', '.svg']);

function stripFormalOnlySecrets(relativePath, input) {
  if (relativePath.replaceAll('\\', '/') !== 'index.html') return input;
  const html = input.toString('utf8').replace(
    /<script\b(?=[^>]*\bsrc\s*=\s*["'][^"']*cert-issue-ca-config\.js(?:\?[^"']*)?["'])[^>]*>\s*<\/script>\s*/gi,
    '',
  );
  if (/cert-issue-ca-config\.js/i.test(html)) {
    throw new Error('Formal index still references fixed test CA material.');
  }
  for (const obsolete of ['capability-hardening.js', 'capability-enforcement.js']) {
    if (html.includes(obsolete)) {
      throw new Error(`Formal index still references obsolete runtime guard: ${obsolete}`);
    }
  }
  return Buffer.from(html, 'utf8');
}

async function walk(current) {
  const files = [];
  for (const entry of await readdir(current, { withFileTypes: true })) {
    const path = join(current, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Source contains a junction/symbolic link: ${path}`);
    if (entry.isDirectory()) files.push(...await walk(path));
    else if (entry.isFile() && !excludedNames.has(entry.name) && !entry.name.endsWith('.map')) files.push(path);
  }
  return files.sort();
}
const files = await walk(sourceRoot);
// These names become Windows paths and dotted EmbeddedResource logical names.
// Reject ambiguity before publishing; otherwise two distinct source files can
// resolve to one desktop asset even though a Unix walk accepted both.
const resourceNames = new Set();
const desktopNames = new Map();
const logicalNames = new Map();
for (const file of files) {
  const name = relative(sourceRoot, file).split(sep).join('/');
  resourceNames.add(name);
  for (const [map, key, label] of [[desktopNames, name.toLowerCase(), 'desktop path'],
    [logicalNames, name.replaceAll('/', '.'), 'embedded logical name']]) {
    if (map.has(key)) throw new Error(`Resource collision (${label}): ${map.get(key)} / ${name}`);
    map.set(key, name);
  }
}
if (!resourceNames.has('index.html')) throw new Error('Embedded application requires index.html; previous output was not replaced.');

function validateEntryResources(html) {
  const scripts = new Map(), styles = [];
  // Inspect external script and resource-link declarations only, not arbitrary
  // JavaScript/CSS or dynamic Worker/fetch paths. Raw script/style bodies and
  // comments are skipped, rather than being mistaken for HTML declarations.
  const origin = new URL('https://offline-crypto-tool.local/');
  let base = new URL('index.html', origin), baseSeen = false;
  const entities = value => value.replace(/&(?:#(x[0-9a-f]+|[0-9]+)|(amp|quot|apos|lt|gt));/gi, (match, numeric, named) => {
    if (!numeric) return {amp:'&',quot:'"',apos:"'",lt:'<',gt:'>'}[named.toLowerCase()];
    const n = numeric[0].toLowerCase() === 'x' ? parseInt(numeric.slice(1), 16) : Number(numeric);
    if (!Number.isInteger(n) || n < 1 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw new Error('Invalid character reference in entry resource URL.');
    return String.fromCodePoint(n);
  });
  const tags = /<!--[\s\S]*?(?:-->|$)|<(script|style|link|base)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  let match;
  while ((match = tags.exec(html))) {
    if (!match[1]) continue;
    const kind = match[1].toLowerCase(), attrs = new Map();
    const attribute = /([^\s=<>/"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
    for (const m of match[2].matchAll(attribute)) {
      const name = m[1].toLowerCase();
      // HTML uses the first occurrence of an attribute, not the last one.
      if (!attrs.has(name)) attrs.set(name, entities(m[2] ?? m[3] ?? m[4] ?? ''));
    }
    if (kind === 'script' || kind === 'style') {
      const end = new RegExp(`</${kind}\\s*>`, 'gi'); end.lastIndex = tags.lastIndex;
      const found = end.exec(html); tags.lastIndex = found ? end.lastIndex : html.length;
    }
    if (kind === 'base' && attrs.has('href') && !baseSeen) {
      base = new URL(attrs.get('href'), base); baseSeen = true; continue;
    }
    const resourceLink = kind === 'link' && /(?:^|\s)(?:stylesheet|icon|preload|modulepreload|manifest)(?:\s|$)/i.test(attrs.get('rel') || '');
    const key = kind === 'script' ? 'src' : resourceLink ? 'href' : null;
    if (!key || !attrs.has(key)) continue;
    const raw = attrs.get(key), url = new URL(raw, base);
    // Do not introduce an external-resource policy or fetch anything at build
    // time. This check only promises to validate local entry dependencies.
    if (url.origin !== origin.origin) continue;
    let pathname;
    try { pathname = decodeURIComponent(url.pathname).slice(1); }
    catch { throw new Error(`Invalid encoded local entry resource: ${raw}`); }
    if (!resourceNames.has(pathname)) throw new Error(`Missing local entry resource: ${raw} (resolved ${pathname})`);
    if (kind === 'script') {
      if (scripts.has(pathname) && scripts.get(pathname) !== url.search) throw new Error(`Conflicting entry script revisions: ${pathname}`);
      scripts.set(pathname, url.search);
    }
    if (kind === 'link' && /(?:^|\s)stylesheet(?:\s|$)/i.test(attrs.get('rel') || '')) styles.push(pathname);
  }
  return { scripts, styles };
}
const stage = `${outputRoot}.stage-${randomUUID()}`;
const backup = `${outputRoot}.backup-${randomUUID()}`;
let movedOld = false;
let published = false;
let inputBytes = 0;
let outputBytes = 0;
let preparedIndex = null;
try {
  await mkdir(stage, { recursive: true });
  for (const sourcePath of files) {
    const relativePath = relative(sourceRoot, sourcePath);
    const input = await readFile(sourcePath);
    const prepared = stripFormalOnlySecrets(relativePath, input);
    if (relativePath.split(sep).join('/') === 'index.html') preparedIndex = prepared.toString('utf8');
    // Gzip alone preserves HTML whitespace, CSS calc() grammar, and all JavaScript bytes.
    const output = textExtensions.has(extname(sourcePath).toLowerCase()) ? gzipSync(prepared, { level: 9 }) : prepared;
    const destination = join(stage, relativePath);
    await mkdir(dirname(destination), { recursive: true });
    await writeFile(destination, output);
    inputBytes += input.length;
    outputBytes += output.length;
  }
  const entry = validateEntryResources(preparedIndex);
  // Check the exact staged bytes about to be published, not a second read of
  // potentially edited sources. Failure still leaves the previous output intact.
  const dependencies = await validateNestedResources({ names: resourceNames, ...entry,
    readText: async name => {
      const data = await readFile(join(stage, name));
      return (textExtensions.has(extname(name).toLowerCase()) ? gunzipSync(data) : data).toString('utf8');
    },
  });
  console.log(`embedded resource dependencies checked: ${dependencies.length} declared local links`);
  await writeFile(join(stage, marker), 'Generated by scripts/build_embedded_app.mjs\n');
  if (outputExists) {
    await rename(outputRoot, backup);
    movedOld = true;
  }
  try {
    await rename(stage, outputRoot);
    published = true;
  }
  catch (error) {
    if (movedOld) {
      await rename(backup, outputRoot);
      movedOld = false;
    }
    throw error;
  }
}
finally {
  if (!published) await rm(stage, { recursive: true, force: true });
  if (published && movedOld) await rm(backup, { recursive: true, force: true });
}
console.log(`embedded app ready: ${files.length} files, ${inputBytes} -> ${outputBytes} bytes`);
