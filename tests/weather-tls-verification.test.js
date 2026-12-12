/**
 * Spec for the weather client's TLS verification.
 *
 * These tests fail while servers/weather-server.js fetches OpenWeatherMap with
 * an HTTPS agent that sets rejectUnauthorized to false. They pass once that
 * client verifies certificates again: an untrusted peer must not receive
 * OPENWEATHERMAP_API_KEY, and a certificate for api.openweathermap.org that
 * chains to a trusted CA must still complete the same tools.
 *
 * Run:
 *   node --test tests/weather-tls-verification.test.js
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const API_KEY = 'placeholder-openweathermap-api-key';
const PEER_MARKER = 'served-by-test-peer';
const HOST = 'api.openweathermap.org';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const serverScript = path.join(repoRoot, 'servers', 'weather-server.js');
const redirectHook = path.join(repoRoot, 'tests', 'weather-tls-redirect.mjs');

const tools = [
  {
    name: 'getCurrentWeather',
    args: { location: 'London,UK', units: 'metric' },
    pathPrefix: '/data/2.5/weather'
  },
  {
    name: 'getWeatherForecast',
    args: { location: 'London,UK', units: 'metric', days: 1 },
    pathPrefix: '/data/2.5/forecast'
  },
  {
    name: 'searchCity',
    args: { query: 'London' },
    pathPrefix: '/geo/1.0/direct'
  }
];

let certDir;

before(() => {
  certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'weather-tls-'));
  generateCerts(certDir);
});

after(() => {
  fs.rmSync(certDir, { recursive: true, force: true });
});

for (const tool of tools) {
  test(`${tool.name} does not send OPENWEATHERMAP_API_KEY to an untrusted certificate`, async () => {
    const peer = await startPeer({
      key: fs.readFileSync(path.join(certDir, 'attacker.key')),
      cert: fs.readFileSync(path.join(certDir, 'attacker.crt'))
    });
    const session = await startWeatherServer(peer.port);
    try {
      const result = await session.client.callTool(
        { name: tool.name, arguments: tool.args },
        undefined,
        { timeout: 15000 }
      );
      const text = toolText(result);
      assert.equal(
        requestCarriesKey(peer.requests),
        false,
        `${tool.name} delivered OPENWEATHERMAP_API_KEY to a peer whose certificate is not trusted`
      );
      assert.equal(
        result.isError,
        true,
        `${tool.name} accepted a response from an untrusted certificate\n${session.stderr()}`
      );
      assert.equal(
        text.includes(PEER_MARKER),
        false,
        `${tool.name} returned a payload produced by an untrusted certificate`
      );
    } finally {
      await session.close();
      await peer.close();
    }
  });
}

test('trusted certificate still serves current weather, forecast, and city search', async () => {
  const peer = await startPeer({
    key: fs.readFileSync(path.join(certDir, 'trusted.key')),
    cert: fs.readFileSync(path.join(certDir, 'trusted.crt'))
  });
  const session = await startWeatherServer(peer.port, {
    NODE_EXTRA_CA_CERTS: path.join(certDir, 'ca.crt')
  });
  try {
    for (const tool of tools) {
      peer.requests.length = 0;
      const result = await session.client.callTool(
        { name: tool.name, arguments: tool.args },
        undefined,
        { timeout: 15000 }
      );
      const text = toolText(result);
      assert.notEqual(
        result.isError,
        true,
        `${tool.name} failed against a trusted certificate: ${text}\n${session.stderr()}`
      );
      assert.equal(
        text.includes(PEER_MARKER),
        true,
        `${tool.name} did not use the response from the verified peer`
      );
      assert.equal(peer.serverNames.includes(HOST), true, `${tool.name} did not use SNI for ${HOST}`);
      const matching = peer.requests.filter(
        (req) => req.url.startsWith(tool.pathPrefix) && req.host === HOST && requestCarriesKey([req])
      );
      assert.equal(
        matching.length,
        1,
        `${tool.name} did not send exactly one verified request to ${HOST}${tool.pathPrefix}`
      );
    }
  } finally {
    await session.close();
    await peer.close();
  }
});

function toolText(result) {
  return (result.content ?? [])
    .map((item) => (item.type === 'text' ? item.text : ''))
    .join('\n');
}

function requestCarriesKey(requests) {
  return requests.some((req) => {
    const query = req.url.includes('?') ? req.url.slice(req.url.indexOf('?') + 1) : '';
    return new URLSearchParams(query).get('appid') === API_KEY;
  });
}

function weatherBody() {
  return {
    name: 'London',
    sys: { country: 'GB' },
    weather: [{ description: PEER_MARKER }],
    main: { temp: 1, feels_like: 1, temp_min: 1, temp_max: 1, humidity: 1 },
    wind: { speed: 1 },
    clouds: { all: 1 },
    dt: 1_700_000_000
  };
}

function forecastBody() {
  return {
    city: { name: 'London', country: 'GB' },
    list: [
      {
        dt: 1_700_000_000,
        main: { temp: 1, feels_like: 1, humidity: 1 },
        weather: [{ description: PEER_MARKER }],
        wind: { speed: 1 }
      }
    ]
  };
}

function cityBody() {
  return [{ name: `London ${PEER_MARKER}`, state: 'England', country: 'GB', lat: 51.5, lon: -0.1 }];
}

function bodyFor(url) {
  if (url.startsWith('/data/2.5/forecast')) return forecastBody();
  if (url.startsWith('/geo/1.0/direct')) return cityBody();
  return weatherBody();
}

function startPeer(tlsOptions) {
  const requests = [];
  const serverNames = [];
  const server = https.createServer(tlsOptions, (req, res) => {
    requests.push({ url: req.url ?? '', host: req.headers.host ?? '' });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(bodyFor(req.url ?? '')));
  });
  server.on('secureConnection', (socket) => {
    serverNames.push(socket.servername || '');
  });
  server.on('tlsClientError', (_error, socket) => {
    serverNames.push(socket?.servername || '');
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        requests,
        serverNames,
        close: () =>
          new Promise((done, fail) => {
            server.closeAllConnections();
            server.close((error) => (error ? fail(error) : done()));
          })
      });
    });
  });
}

async function startWeatherServer(port, extraEnv = {}) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverScript],
    cwd: repoRoot,
    stderr: 'pipe',
    env: {
      OPENWEATHERMAP_API_KEY: API_KEY,
      WEATHER_TLS_REDIRECT_PORT: String(port),
      NODE_OPTIONS: `--import ${redirectHook}`,
      ...extraEnv
    }
  });
  const stderrChunks = [];
  transport.stderr.on('data', (chunk) => {
    stderrChunks.push(chunk);
  });
  const client = new Client({ name: 'weather-tls-test', version: '1.0.0' });
  await client.connect(transport);
  return {
    client,
    close: () => client.close(),
    stderr: () => Buffer.concat(stderrChunks).toString('utf8')
  };
}

function openssl(args) {
  execFileSync('openssl', args, { stdio: 'ignore' });
}

function generateCerts(dir) {
  const attackerKey = path.join(dir, 'attacker.key');
  const attackerCsr = path.join(dir, 'attacker.csr');
  const attackerCert = path.join(dir, 'attacker.crt');
  const attackerCaKey = path.join(dir, 'attacker-ca.key');
  const attackerCaCert = path.join(dir, 'attacker-ca.crt');
  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  const trustedKey = path.join(dir, 'trusted.key');
  const trustedCsr = path.join(dir, 'trusted.csr');
  const trustedCert = path.join(dir, 'trusted.crt');
  const san = path.join(dir, 'san.cnf');
  fs.writeFileSync(san, `subjectAltName=DNS:${HOST}\n`);

  openssl([
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-keyout',
    attackerCaKey,
    '-out',
    attackerCaCert,
    '-days',
    '1',
    '-nodes',
    '-subj',
    '/CN=Untrusted Weather CA'
  ]);
  openssl([
    'req',
    '-newkey',
    'rsa:2048',
    '-keyout',
    attackerKey,
    '-out',
    attackerCsr,
    '-nodes',
    '-subj',
    `/CN=${HOST}`
  ]);
  openssl([
    'x509',
    '-req',
    '-in',
    attackerCsr,
    '-CA',
    attackerCaCert,
    '-CAkey',
    attackerCaKey,
    '-CAcreateserial',
    '-out',
    attackerCert,
    '-days',
    '1',
    '-extfile',
    san
  ]);

  openssl([
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-keyout',
    caKey,
    '-out',
    caCert,
    '-days',
    '1',
    '-nodes',
    '-subj',
    '/CN=Trusted Weather Test CA'
  ]);
  openssl([
    'req',
    '-newkey',
    'rsa:2048',
    '-keyout',
    trustedKey,
    '-out',
    trustedCsr,
    '-nodes',
    '-subj',
    `/CN=${HOST}`
  ]);
  openssl([
    'x509',
    '-req',
    '-in',
    trustedCsr,
    '-CA',
    caCert,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    trustedCert,
    '-days',
    '1',
    '-extfile',
    san
  ]);
}
