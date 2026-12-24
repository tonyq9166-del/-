import assert from 'node:assert/strict';
import { access, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { join, resolve } from 'node:path';

const repoRoot = resolve(process.argv[2] || '.');
const paths = Object.freeze({
  agents: 'AGENTS.md',
  index: 'prototype/offline-crypto-tool/index.html',
  pkcs10: 'prototype/offline-crypto-tool/standard-pkcs10.js',
  releaseIntegrity: 'prototype/offline-crypto-tool/release-integrity.js',
  embeddedBuilder: 'scripts/build_embedded_app.mjs',
  desktopProject: 'desktop/OfflineCryptoTool/OfflineCryptoTool.csproj',
  desktopSecurity: 'desktop/OfflineCryptoTool/Form1.Security.cs',
  nativeBridge: 'desktop/OfflineCryptoTool/NativeCryptoBridge.cs',
  nativeProcess: 'desktop/OfflineCryptoTool/NativeEngineProcess.cs',
  goMain: 'native/crypto-engine/main.go',
  goTests: 'native/crypto-engine/main_test.go',
  goMod: 'native/crypto-engine/go.mod',
});

async function read(relativePath) {
  return readFile(join(repoRoot, relativePath), 'utf8');
}
function requireText(text, needle, label) {
  assert.ok(text.includes(needle), `${label}: missing ${JSON.stringify(needle)}`);
}
function forbidText(text, needle, label) {
  assert.ok(!text.includes(needle), `${label}: forbidden ${JSON.stringify(needle)}`);
}
function nodeCheck(relativePath) {
  const result = spawnSync(process.execPath, ['--check', join(repoRoot, relativePath)], { encoding: 'utf8' });
  assert.equal(result.status, 0, `${relativePath} syntax check failed:\n${result.stderr || result.stdout}`);
}
async function requireAbsent(relativePath) {
  await assert.rejects(access(join(repoRoot, relativePath)), /ENOENT/, `${relativePath} must be absent`);
}

async function verifyFormalResourceFixture() {
  const id = randomUUID();
  const source = join(repoRoot, '.tmp', `formal-source-${id}`);
  const output = join(repoRoot, '.tmp', `formal-output-${id}`);
  try {
    await mkdir(source, { recursive: true });
    await writeFile(join(source, 'index.html'), [
      '<!doctype html>',
      '<script src="./cert-issue-ca-config.js"></script>',
      '<script src="./app.js"></script>',
      '<script src="./standard-pkcs10.js"></script>',
      '<script src="./release-integrity.js"></script>',
    ].join(''), 'utf8');
    await writeFile(join(source, 'app.js'), 'window.appReady=true;', 'utf8');
    await writeFile(join(source, 'standard-pkcs10.js'), 'window.pkcs10Ready=true;', 'utf8');
    await writeFile(join(source, 'release-integrity.js'), 'window.integrityReady=true;', 'utf8');
    await writeFile(join(source, 'cert-issue-ca-config.js'), 'PRIVATE_TEST_CA', 'utf8');
    await writeFile(join(source, 'capability-hardening.js'), 'obsolete=true;', 'utf8');
    await writeFile(join(source, 'capability-enforcement.js'), 'obsolete=true;', 'utf8');

    const result = spawnSync(process.execPath, [join(repoRoot, paths.embeddedBuilder), source, output], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, `formal resource fixture failed:\n${result.stderr || result.stdout}`);
    for (const name of ['cert-issue-ca-config.js', 'capability-hardening.js', 'capability-enforcement.js']) {
      await assert.rejects(readFile(join(output, name)), /ENOENT/, `${name} entered formal resources`);
    }
    const html = gunzipSync(await readFile(join(output, 'index.html'))).toString('utf8');
    for (const name of ['cert-issue-ca-config.js', 'capability-hardening.js', 'capability-enforcement.js']) {
      assert.ok(!html.includes(name), `formal index still references ${name}`);
    }
    assert.ok(html.includes('standard-pkcs10.js') && html.includes('release-integrity.js'),
      'formal index lost required PKCS#10 or release-integrity script');
    // Obsolete guards must fail packaging, not be silently excused by a test
    // that expects success. The previously published output must survive.
    for (const obsolete of ['capability-hardening.js', 'capability-enforcement.js']) {
      await writeFile(join(source, 'index.html'), `${html}<script src="./${obsolete}"></script>`, 'utf8');
      const rejected = spawnSync(process.execPath, [join(repoRoot, paths.embeddedBuilder), source, output], { cwd: repoRoot, encoding: 'utf8' });
      assert.notEqual(rejected.status, 0, `obsolete guard was accepted: ${obsolete}`);
      assert.match(rejected.stderr, /obsolete runtime guard/);
      assert.equal(gunzipSync(await readFile(join(output, 'index.html'))).toString('utf8'), html,
        'failed resource build changed the previously generated bundle');
    }
  } finally {
    await rm(source, { recursive: true, force: true });
    await rm(output, { recursive: true, force: true });
  }
}

const source = Object.fromEntries(await Promise.all(
  Object.entries(paths).map(async ([key, path]) => [key, await read(path)]),
));
for (const path of [paths.pkcs10, paths.releaseIntegrity, paths.embeddedBuilder]) nodeCheck(path);
for (const obsolete of [
  'prototype/offline-crypto-tool/capability-hardening.js',
  'prototype/offline-crypto-tool/capability-enforcement.js',
  'installer/OfflineCryptoToolInstaller/Program.cs',
  'installer/OfflineCryptoToolInstaller/AtomicInstallerEngine.cs',
]) await requireAbsent(obsolete);

assert.match(source.agents, /`master` 是(?:本仓库唯一允许存在的远程分支|唯一允许的远程分支与开发、测试、集成、发布主线)/, 'master-only policy');
requireText(source.agents, '不得用自定义 KDF、摘要扩展、异或或内部往返结果冒充', 'algorithm authenticity policy');
requireText(source.agents, '自检通过不等于独立互操作验收', 'self-test evidence boundary');

forbidText(source.index, 'cert-issue-ca-config.js', 'fixed CA loader');
forbidText(source.index, 'capability-hardening.js', 'obsolete hardening loader');
forbidText(source.index, 'capability-enforcement.js', 'obsolete enforcement loader');
assert.ok(source.index.lastIndexOf('app.js') < source.index.lastIndexOf('standard-pkcs10.js') &&
          source.index.lastIndexOf('standard-pkcs10.js') < source.index.lastIndexOf('release-integrity.js'),
  'runtime script order is not deterministic');

for (const needle of ['generateKey', 'exportKey("spki"', 'exportKey("pkcs8"', 'subtle.sign', 'CERTIFICATE REQUEST'])
  requireText(source.pkcs10, needle, `real PKCS#10 path ${needle}`);
for (const needle of ['ensureNativeEngineReady', 'data.engine === "gmsm"', 'data.version === "v0.43.0"', 'data.zuc === true', 'data.sm9 === true'])
  requireText(source.releaseIntegrity, needle, `native self-test gate ${needle}`);
forbidText(source.releaseIntegrity, 'navigator.webdriver', 'production webdriver bypass');
forbidText(source.releaseIntegrity, 'automated-regression', 'production query bypass');

requireText(source.embeddedBuilder, "'cert-issue-ca-config.js'", 'fixed CA exclusion');
requireText(source.embeddedBuilder, "'capability-hardening.js'", 'obsolete hardening exclusion');
requireText(source.embeddedBuilder, "'capability-enforcement.js'", 'obsolete enforcement exclusion');
requireText(source.embeddedBuilder, 'stripFormalOnlySecrets', 'formal index sanitization');
await verifyFormalResourceFixture();

requireText(source.desktopProject, 'BuildEmbeddedWebApp', 'Release embedded UI build');
requireText(source.desktopProject, '<LogicalName>OfflineCryptoTool.EmbeddedApp.', 'embedded URL paths retain exact resource names');
requireText(source.desktopProject, "Copy('%(_EmbeddedWebAsset.RecursiveDir)').Replace('\\', '.').Replace('/', '.')", 'only path separators are transformed in resource routes');
requireText(source.desktopProject, '<WithCulture>false</WithCulture>', 'web assets must not become satellite culture resources');
requireText(source.desktopProject, 'EmbeddedResource Include="$(NativeCryptoEnginePath)"', 'embedded native engine');
requireText(source.goMod, 'github.com/emmansun/gmsm v0.43.0', 'pinned gmsm dependency');
for (const dependency of ['/gmsm/zuc', '/gmsm/sm9', '/gmsm/pkcs7', '/gmsm/sm2'])
  requireText(source.goMain, dependency, `native dependency ${dependency}`);
for (const command of ['zucCrypt', 'zucMac', 'sm9Sign', 'sm9Verify', 'sm9Encrypt', 'sm9Decrypt', 'sm2Agreement', 'pkcs7Sign', 'pkcs7Verify'])
  requireText(source.goMain, `case "${command}"`, `native command ${command}`);
requireText(source.goMain, 'runSelfTest', 'native runtime self-test');
for (const testName of [
  'TestHandleRejectsUnknownCommand',
  'TestZUCCommandKnownVectorAndRoundTrip',
  'TestSM9SignVerifyAndTamper',
  'TestSM9EncryptDecryptWrapAndAgreement',
  'TestSM2AgreementAndBounds',
  'TestPKCS7AttachedDetachedAndTamper',
  'TestSelfTestContract',
]) requireText(source.goTests, `func ${testName}`, `native test ${testName}`);
requireText(source.nativeBridge, 'SHA256.HashData', 'native engine hash verification');
requireText(source.nativeBridge, 'NativeEngineProcess.RunAsync', 'desktop uses the bounded process component');
requireText(source.nativeBridge, 'NativeEngineProcess.Parse(output)', 'desktop validates exit and result envelope');
requireText(source.nativeBridge, 'deadline.CancelAfter(NativeCryptoEngineTimeoutMs)', 'whole-operation deadline');
assert.ok(source.nativeBridge.indexOf('deadline.CancelAfter(') < source.nativeBridge.indexOf('await EnsureNativeCryptoEngineAsync('), 'deadline must precede extraction and stdin');
assert.ok(source.nativeProcess.indexOf('var stdout = Drain(') < source.nativeProcess.indexOf('var send = Send()'), 'output drains must start before stdin');
requireText(source.nativeProcess, 'Task.WhenAll(stdout, stderr, send, exited)', 'all I/O and exit tasks must be observed');
requireText(source.nativeProcess, 'output.ExitCode != 0', 'failed process results must be rejected');
requireText(source.nativeProcess, 'WaitForExitAsync', 'bounded native process execution');
requireText(source.nativeProcess, 'Kill(entireProcessTree: true)', 'native process timeout kill');

for (const needle of [
  'IsTrustedApplicationUri(args.Source)',
  'AllowedNativeBridgeCommands',
  'AllowedNativeCryptoCommands',
  'IsAllowedBrowserSelection',
  'BuildStrictCaptureFilterAsync',
  'tls13CaptureDeleteLast',
  'data["captureOk"]',
  'data["keylogOk"]',
  'data["analysisOk"]',
  'StopProcessTreeAsync(session.BrowserProcess)',
  'IsTrustedCaptureDirectory',
  'args.Cancel = true',
]) requireText(source.desktopSecurity, needle, `desktop security ${needle}`);

console.log('Desktop, engine and resource security checks passed');
