/**
 * Spec for installServerDependencies: caller-supplied package names must not
 * be executed by a shell.
 *
 * These tests fail while package names are joined into a string and passed to
 * child_process.exec. They pass once a dependency entry cannot run shell syntax.
 *
 * The only shell invocation of caller input in this repository is
 * installServerDependencies. runServerDirectly spawns node with an argument
 * array and is not part of this bug.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm, cp, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const creatorServerSource = path.join(repoRoot, 'creator-server.js');

async function fileExists(filePath) {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function withInstaller(packageJsonDependencies, run) {
  const projectDir = await mkdtemp(path.join(repoRoot, '.injection-test-'));
  const marker = path.join(projectDir, 'shell-marker');
  const stderrChunks = [];
  let transport;
  let client;

  try {
    await writeFile(
      path.join(projectDir, 'package.json'),
      JSON.stringify(
        {
          name: 'mcp-project',
          version: '1.0.0',
          type: 'module',
          dependencies: packageJsonDependencies,
        },
        null,
        2
      )
    );
    await cp(creatorServerSource, path.join(projectDir, 'creator-server.js'));

    transport = new StdioClientTransport({
      command: process.execPath,
      args: [path.join(projectDir, 'creator-server.js')],
      cwd: projectDir,
      stderr: 'pipe',
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME ?? tmpdir(),
        npm_config_offline: 'true',
        npm_config_audit: 'false',
        npm_config_fund: 'false',
        npm_config_update_notifier: 'false',
      },
    });
    transport.stderr.on('data', (chunk) => {
      stderrChunks.push(chunk.toString());
    });

    client = new Client({ name: 'install-injection-test', version: '1.0.0' });
    await client.connect(transport);

    const listed = await client.listTools();
    const tool = listed.tools.find((entry) => entry.name === 'installServerDependencies');
    assert.ok(tool, 'installServerDependencies is not exposed by the server');

    await run({
      client,
      marker,
      stderr: () => stderrChunks.join(''),
    });
  } finally {
    try {
      await client?.close();
    } catch {
      // The server process may already have exited after a rejected install.
    }
    await rm(projectDir, { recursive: true, force: true });
  }
}

async function callInstall(client, dependencies) {
  try {
    return await client.callTool(
      {
        name: 'installServerDependencies',
        arguments: { dependencies },
      },
      undefined,
      { timeout: 20000 }
    );
  } catch (error) {
    return {
      isError: true,
      content: [
        {
          type: 'text',
          text: error instanceof Error ? error.message : String(error),
        },
      ],
    };
  }
}

function responseText(result) {
  return (result.content ?? [])
    .map((item) => (item.type === 'text' ? item.text : ''))
    .join('\n');
}

const cases = [
  {
    name: 'semicolon separates a second command',
    dependencies: {},
    build: (marker) => [`; /bin/touch ${marker} ;`],
  },
  {
    name: 'command substitution runs inside the package name',
    dependencies: {},
    build: (marker) => [`$(/bin/touch ${marker})`],
  },
  {
    name: 'backtick substitution runs inside the package name',
    dependencies: {},
    build: (marker) => [`\`/bin/touch ${marker}\``],
  },
  {
    name: 'a newline separates a second command',
    dependencies: {},
    build: (marker) => [`\n/bin/touch ${marker}\n`],
  },
  {
    name: 'ampersand runs a second command after npm returns',
    dependencies: {},
    build: (marker) => [`&& /bin/touch ${marker} ;`],
  },
  {
    name: 'a metacharacter after an @-scoped token is still executed',
    dependencies: {},
    build: (marker) => [`@scope/pkg; /bin/touch ${marker} ;`],
  },
  {
    name: 'joining the dependency list with spaces still executes a later entry',
    dependencies: {},
    build: (marker) => ['left-pad', `; /bin/touch ${marker} ;`],
  },
  {
    name: 'an existing package.json key does not drop a different shell payload',
    dependencies: { zod: '^3.22.4' },
    build: (marker) => ['zod', `; /bin/touch ${marker} ;`],
  },
];

test('a dependency string with no shell syntax does not create the sentinel file', async () => {
  await withInstaller({}, async ({ client, marker }) => {
    const result = await callInstall(client, ['this-package-does-not-exist-zz']);
    assert.equal(
      await fileExists(marker),
      false,
      `sentinel appeared without shell syntax in the package name.\nresponse=${responseText(result)}`
    );
  });
});

for (const spec of cases) {
  test(spec.name, async () => {
    await withInstaller(spec.dependencies, async ({ client, marker, stderr }) => {
      const dependencies = spec.build(marker);
      const result = await callInstall(client, dependencies);
      assert.equal(
        await fileExists(marker),
        false,
        `installServerDependencies executed shell syntax from a package name.\n` +
          `dependencies=${JSON.stringify(dependencies)}\n` +
          `response=${responseText(result)}\n` +
          `stderr=${stderr()}`
      );
    });
  });
}
