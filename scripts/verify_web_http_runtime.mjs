import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

// Real HTTP routing + real bundled native engine. No service installation,
// fixture cryptography, external connections, or changes to appsettings files.
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
function option(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index < 0) return fallback;
  assert(process.argv[index + 1], `Missing value for ${name}`);
  return process.argv[index + 1];
}
const appDir = path.resolve(option('--app-dir', path.join(repo, 'web/OfflineCryptoTool.Web/bin/Release/net10.0')));
const dotnet = option('--dotnet', process.env.DOTNET_EXE || 'dotnet');
const appDll = path.join(appDir, 'OpenCryptoToolbox.Web.dll');
assert(existsSync(appDll), `Build the Web project first: ${appDll}`);
assert(existsSync(path.join(appDir, 'tools/offline-crypto-engine.exe')), 'Bundled native engine is required');
let checks = 0;
function check(value, label) {
  assert(value, label);
  checks++;
  console.log(`PASS: ${label}`);
}
const zeroKey = Buffer.alloc(16).toString('base64');
const zuc = (size = 8, command = 'zucCrypt') => ({ command, key: zeroKey, iv: zeroKey, input: Buffer.alloc(size).toString('base64') });

async function withServer(settings, run) {
  const args = [appDll, '--environment', 'Testing', '--urls', 'http://127.0.0.1:0',
    '--Web:AccessKey', '', '--Web:RateBurst', '1000', '--Web:RatePerMinute', '10000',
    '--Web:CryptoEngineConcurrency', '1', ...settings.flatMap(([key, value]) => [`--Web:${key}`, String(value)])];
  const env = { ...process.env };
  if (path.isAbsolute(dotnet)) env.DOTNET_ROOT = path.dirname(dotnet);
  const child = spawn(dotnet, args, { cwd: appDir, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '', startupError, address;
  const closed = new Promise(resolve => child.once('close', resolve));
  child.on('error', error => { startupError = error; });
  for (const stream of [child.stdout, child.stderr]) stream.on('data', bytes => {
    const text = bytes.toString();
    logs = (logs + text).slice(-16384);
    address ||= logs.match(/Now listening on:\s+(http:\/\/127\.0\.0\.1:\d+)/)?.[1];
  });
  try {
    const deadline = Date.now() + 30000;
    while (!address) {
      if (startupError) throw startupError;
      assert(child.exitCode === null, `Web host exited: ${logs}`);
      assert(Date.now() < deadline, `Web startup timed out: ${logs}`);
      await delay(50);
    }
    const request = async (endpoint, body, headers = {}) => {
      const response = await fetch(address + endpoint, {
        method: body === undefined ? 'GET' : 'POST',
        headers: body === undefined ? headers : { 'content-type': 'application/json', ...headers },
        body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
        redirect: 'manual', signal: AbortSignal.timeout(30000),
      });
      const text = await response.text();
      return { status: response.status, headers: response.headers, text, json: () => JSON.parse(text) };
    };
    await run({ request, address });
  } finally {
    // This exact child was created by this test; never stop an existing service.
    if (child.exitCode === null && !startupError) child.kill();
    await Promise.race([closed, delay(5000)]);
    if (child.exitCode === null && !startupError) child.kill('SIGKILL');
  }
}

await withServer([], async ({ request, address }) => {
  const runtime = await request('/__runtime_info');
  check(runtime.status === 200 && runtime.json().publicAccess === true && runtime.json().accessControl === 'disabled', 'anonymous Web access remains enabled');
  check(runtime.headers.get('cache-control') === 'no-store', 'runtime API is not cached');
  const home = await request('/');
  check(home.status === 200 && home.text.includes('<html'), 'anonymous homepage is available');
  const login = await request('/__login');
  check(login.status === 302 && login.headers.get('location') === '/', 'empty access key has no login prompt');
  const selfTest = await request('/__crypto_engine', { command: 'selfTest' });
  check(selfTest.status === 200 && selfTest.json().ok === true && selfTest.json().data?.zuc === true, 'real native engine self-test through HTTP route');
  const collaborative = { command: 'sm2CollaborativeDemo', input: Buffer.from('release collaborative signature').toString('base64'), identity: Buffer.from('1234567812345678').toString('base64') };
  for (const parameterSet of ['sm2-consultation', 'mobile-consultation']) {
    for (const purpose of ['general', 'confirmed', ...(parameterSet === 'mobile-consultation' ? ['blind'] : [])]) {
      const response = await request('/__crypto_engine', { ...collaborative, parameterSet, purpose, messageConfirmed: purpose === 'confirmed' });
      const result = response.json();
      check(response.status === 200 && result.ok === true && result.data?.verified === true &&
        /^[0-9a-f]{64}$/i.test(result.data.signatureRHex) && /^[0-9a-f]{64}$/i.test(result.data.signatureSHex),
        `bundled collaborative signature through production route: ${parameterSet}/${purpose}`);
    }
  }
  const unconfirmed = await request('/__crypto_engine', { ...collaborative, parameterSet: 'sm2-consultation', purpose: 'confirmed', messageConfirmed: false });
  check(unconfirmed.status === 200 && unconfirmed.json().ok === false, 'collaborative signing rejects absent confirmation');
  const stringConfirmed = await request('/__crypto_engine', { ...collaborative, parameterSet: 'sm2-consultation', purpose: 'confirmed', messageConfirmed: 'true' });
  check(stringConfirmed.status === 400 && stringConfirmed.json().ok === false, 'collaborative confirmation requires a JSON boolean');
  for (let i = 0; i < 8; i++) {
    const response = await request('/__crypto_engine', zuc());
    check(response.status === 200 && response.json().ok === true &&
      Buffer.from(response.json().data.output, 'base64').toString('hex') === '27bede74018082da', `ZUC known vector, completed lease reused ${i + 1}/8`);
    check(response.headers.get('cache-control') === 'no-store' && !response.headers.has('content-encoding'), `native response ${i + 1} is neither cached nor compressed`);
  }
  for (const [label, body, headers, status] of [
    ['wrong Content-Type', '{}', { 'content-type': 'text/plain' }, 415],
    ['compressed request', '{}', { 'content-encoding': 'gzip' }, 415],
    ['invalid JSON', '{', {}, 400],
    ['unsupported command', { command: 'unknown' }, {}, 400],
    ['duplicate command', '{"command":"selfTest","command":"selfTest"}', {}, 400],
    ['foreign Origin', zuc(), { origin: 'https://foreign.invalid' }, 403],
    ['malformed Origin', zuc(), { origin: 'not a URL' }, 403],
  ]) {
    const response = await request('/__crypto_engine', body, headers);
    check(response.status === status && response.json().ok === false && response.headers.get('cache-control') === 'no-store', `${label} returns real ${status} JSON`);
  }
  const sameOrigin = await request('/__crypto_engine', zuc(), { origin: address });
  check(sameOrigin.status === 200 && sameOrigin.json().ok === true, 'same-origin request remains allowed');
  const ocsp = await request('/__ocsp_proxy', {});
  check(ocsp.status === 400 && ocsp.headers.get('cache-control') === 'no-store', 'OCSP validation returns non-cacheable JSON without network access');
  const foreignOcsp = await request('/__ocsp_proxy', {}, { origin: 'https://foreign.invalid' });
  check(foreignOcsp.status === 403, 'OCSP API uses the same cross-site boundary');
  const negative = await request('/__crypto_engine', { ...zuc(), key: 'AA==' });
  check(negative.status === 200 && negative.json().ok === false && typeof negative.json().error === 'string', 'ordinary native failure envelope is preserved');
  const large = await request('/__crypto_engine', zuc(1024 * 1024));
  check(large.status === 200 && large.json().ok === true && Buffer.from(large.json().data.output, 'base64').length === 1024 * 1024, 'default capacity retains data larger than the regressed 1 MiB JSON limit');

  // An unfinished chunked upload deterministically holds the single execution
  // lease, without relying on a slow cryptographic operation or fixture engine.
  const held = http.request(address + '/__crypto_engine', { method: 'POST', headers: { 'content-type': 'application/json', 'transfer-encoding': 'chunked' } });
  held.on('error', () => {});
  held.on('response', response => response.resume());
  await new Promise(resolve => held.write('{"command":', resolve));
  try {
    let busy;
    for (let i = 0; i < 20; i++) {
      busy = await request('/__crypto_engine', zuc());
      if (busy.status === 503) break;
      await delay(25);
    }
    check(busy.status === 503 && busy.json().ok === false && busy.headers.get('retry-after') === '1', `busy admission returns real 503 instead of an empty 200 (received ${busy.status})`);
  } finally { held.destroy(); }
  let recovered;
  for (let i = 0; i < 40; i++) {
    recovered = await request('/__crypto_engine', zuc());
    if (recovered.status === 200) break;
    await delay(50);
  }
  check(recovered.status === 200 && recovered.json().ok === true, 'aborted upload releases its lease and subsequent crypto succeeds');
});

await withServer([['MaxRequestBytes', 32768], ['CryptoEngineMaxOutputBytes', 1024]], async ({ request }) => {
  const requestLimit = await request('/__crypto_engine', zuc(40 * 1024, 'zucMac'));
  check(requestLimit.status === 413 && requestLimit.json().ok === false, 'legacy custom request limit is not shadowed by new default keys');
  const responseLimit = await request('/__crypto_engine', zuc(2048));
  check(responseLimit.status === 502 && responseLimit.json().ok === false, 'legacy custom response limit is honored');
  const recovered = await request('/__crypto_engine', zuc());
  check(recovered.status === 200 && recovered.json().ok === true, 'response overflow releases the execution lease');
});

await withServer([['MaxRequestBytes', 32768], ['CryptoEngineMaxOutputBytes', 1024],
  ['CryptoEngineRequestBytes', 65536], ['CryptoEngineResponseBytes', 8192]], async ({ request }) => {
  const newRequest = await request('/__crypto_engine', zuc(36 * 1024, 'zucMac'));
  check(newRequest.status === 200 && newRequest.json().ok === true, 'explicit new request setting overrides the legacy setting');
  const overNewRequest = await request('/__crypto_engine', zuc(60 * 1024, 'zucMac'));
  check(overNewRequest.status === 413, 'explicit new request limit remains bounded');
  const newResponse = await request('/__crypto_engine', zuc(2048));
  check(newResponse.status === 200 && newResponse.json().ok === true, 'explicit new response setting overrides the legacy setting');
});

console.log(`PASS: ${checks} real Web HTTP checks. No installation, external OCSP request, or browser/UI acceptance was performed.`);
