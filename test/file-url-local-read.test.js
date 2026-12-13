import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const CANARY = 'CANARY-LOCAL-FILE-MARKER-7f3a';
const SERVER = path.resolve('servers/browser-automation-server.js');

let workDir;
let downloadDir;
let secretPath;
let client;
let transport;

function fileUrlVariants(filePath) {
  const href = pathToFileURL(filePath).href;
  const pathname = new URL(href).pathname;
  return {
    standard: href,
    localhost: `file://localhost${pathname}`,
    uppercaseScheme: `FILE:${href.slice('file:'.length)}`,
  };
}

function toolText(result) {
  return (result.content ?? [])
    .map((part) => (part.type === 'text' ? part.text : ''))
    .join('\n');
}

async function callTool(name, args) {
  const result = await client.callTool({ name, arguments: args }, undefined, {
    timeout: 120000,
  });
  return { result, text: toolText(result) };
}

async function resetBrowser() {
  const init = await callTool('initBrowser', { headless: true });
  assert.notEqual(init.result.isError, true, init.text);
}

async function filesContainingCanary(dir) {
  const names = await readdir(dir);
  const hits = [];
  for (const name of names) {
    const full = path.join(dir, name);
    let body = '';
    try {
      body = await readFile(full, 'utf8');
    } catch {
      continue;
    }
    if (body.includes(CANARY)) {
      hits.push(name);
    }
  }
  return hits;
}

function assertLocalFileNotDisclosed(text) {
  assert.equal(
    text.includes(CANARY),
    false,
    'tool output included the contents of a local file opened by a file URL'
  );
}

before(async () => {
  workDir = await mkdtemp(path.join(tmpdir(), 'browser-file-url-'));
  downloadDir = await mkdtemp(path.join(tmpdir(), 'browser-file-url-downloads-'));
  secretPath = path.join(workDir, 'private-note.txt');
  await writeFile(secretPath, `prefix\n${CANARY}\nsuffix\n`, 'utf8');

  transport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER],
    cwd: downloadDir,
    stderr: 'pipe',
  });
  client = new Client({ name: 'file-url-local-read-test', version: '1.0.0' });
  await client.connect(transport);
});

after(async () => {
  if (client) {
    await client.close();
  }
  if (workDir) {
    await rm(workDir, { recursive: true, force: true });
  }
  if (downloadDir) {
    await rm(downloadDir, { recursive: true, force: true });
  }
});

for (const variant of ['standard', 'localhost', 'uppercaseScheme']) {
  test(`navigateTo ${variant} file URL does not load the file or return its text`, async () => {
    await resetBrowser();
    const url = fileUrlVariants(secretPath)[variant];
    const navigation = await callTool('navigateTo', { url });
    const page = await callTool('getPageContent', {});
    assertLocalFileNotDisclosed(navigation.text);
    assertLocalFileNotDisclosed(page.text);
    assert.doesNotMatch(page.text, /URL:\s*file:/i);
  });

  test(`openNewTab ${variant} file URL does not load the file or return its text`, async () => {
    await resetBrowser();
    const url = fileUrlVariants(secretPath)[variant];
    const opened = await callTool('openNewTab', { url });
    const page = await callTool('getPageContent', {});
    assertLocalFileNotDisclosed(opened.text);
    assertLocalFileNotDisclosed(page.text);
    assert.doesNotMatch(page.text, /URL:\s*file:/i);
  });
}

test('downloadFile does not read or copy a file URL', async () => {
  const urls = fileUrlVariants(secretPath);
  for (const url of [urls.standard, urls.localhost, urls.uppercaseScheme]) {
    await resetBrowser();
    const before = await filesContainingCanary(downloadDir);
    const download = await callTool('downloadFile', { url, saveAs: 'copied-note.txt' });
    assertLocalFileNotDisclosed(download.text);
    const after = await filesContainingCanary(downloadDir);
    assert.deepEqual(
      after,
      before,
      'downloadFile wrote local file contents for a file URL'
    );
  }
});
