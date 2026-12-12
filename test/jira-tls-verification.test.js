import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const repoRoot = new URL("..", import.meta.url).pathname;
const placeholderEmail = "jira-user@example.com";
const placeholderToken = "placeholder-jira-api-token";

function makeUntrustedCertificate() {
  const dir = mkdtempSync(join(tmpdir(), "jira-tls-"));
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=untrusted.example",
    ],
    { stdio: "ignore" }
  );
  return {
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function startUntrustedJiraPeer(certificate) {
  const received = [];
  const server = https.createServer(
    { key: certificate.key, cert: certificate.cert },
    (req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const authorization = req.headers.authorization;
        received.push({
          method: req.method,
          url: req.url,
          authorization,
          hasAuthorization: typeof authorization === "string" && authorization.length > 0,
          authorizationIsBasic:
            typeof authorization === "string" && authorization.startsWith("Basic "),
          body,
        });
        const payload =
          req.method === "GET"
            ? "[]"
            : JSON.stringify({
                key: "TEST-1",
                fields: {
                  summary: "ignored",
                  status: { name: "Open" },
                  issuetype: { name: "Task" },
                  project: { id: "1" },
                  priority: { name: "Medium" },
                  assignee: null,
                  reporter: { displayName: "Test" },
                  created: "2020-01-01T00:00:00.000Z",
                  updated: "2020-01-01T00:00:00.000Z",
                  labels: [],
                },
              });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(payload);
      });
    }
  );

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        received,
        baseUrl: `https://127.0.0.1:${port}`,
        close() {
          return new Promise((done, fail) => {
            server.close((error) => (error ? fail(error) : done()));
          });
        },
      });
    });
  });
}

async function callJiraTool(baseUrl, name, args) {
  const stderr = [];
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(repoRoot, "servers/jira-server.js")],
    cwd: repoRoot,
    stderr: "pipe",
    env: {
      JIRA_EMAIL: placeholderEmail,
      JIRA_API_TOKEN: placeholderToken,
      JIRA_BASE_URL: baseUrl,
    },
  });
  transport.stderr.on("data", (chunk) => stderr.push(chunk.toString("utf8")));
  const client = new Client({ name: "jira-tls-test", version: "0.0.0" });
  await client.connect(transport);
  try {
    return await client.callTool(
      { name, arguments: args },
      undefined,
      { timeout: 15000 }
    );
  } catch (error) {
    error.jiraStderr = stderr.join("");
    throw error;
  } finally {
    await client.close();
  }
}

function authorizationMatchesConfiguredCredential(authorization) {
  const expected = Buffer.from(`${placeholderEmail}:${placeholderToken}`).toString("base64");
  return authorization === `Basic ${expected}`;
}

function credentialDeliveries(received) {
  return received
    .filter((request) => request.hasAuthorization)
    .map((request) => ({
      method: request.method,
      url: request.url,
      authorizationIsBasic: request.authorizationIsBasic,
      authorizationMatchesConfiguredCredential: authorizationMatchesConfiguredCredential(
        request.authorization
      ),
    }));
}

describe("Jira client TLS verification", { concurrency: 1 }, () => {
  let certificate;
  let peer;

  test("setup", async () => {
    certificate = makeUntrustedCertificate();
    peer = await startUntrustedJiraPeer(certificate);
  });

  test("Node's default fetch rejects this certificate before sending a request", async () => {
    const before = peer.received.length;
    await assert.rejects(
      () => fetch(`${peer.baseUrl}/rest/api/3/project`),
      (error) => {
        const code = error?.cause?.code;
        assert.ok(
          code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
            code === "SELF_SIGNED_CERT_IN_CHAIN" ||
            code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
          `expected a certificate verification error, received ${code}`
        );
        return true;
      }
    );
    assert.equal(peer.received.length, before);
  });

  test("listProjects does not send the API token to an untrusted certificate", async () => {
    const before = peer.received.length;
    const result = await callJiraTool(peer.baseUrl, "listProjects", {});
    const delivered = credentialDeliveries(peer.received.slice(before));
    assert.deepEqual(
      delivered,
      [],
      "listProjects completed a TLS handshake with an untrusted certificate and sent the Basic credential"
    );
    assert.equal(result.isError, true);
  });

  test("createIssue does not send issue contents or the API token to an untrusted certificate", async () => {
    const before = peer.received.length;
    const summary = "tls-verification-probe";
    const result = await callJiraTool(peer.baseUrl, "createIssue", {
      projectKey: "TLS",
      summary,
      description: "issue body must not reach an untrusted peer",
    });
    const delivered = peer.received.slice(before).map((request) => ({
      method: request.method,
      url: request.url,
      authorizationIsBasic: request.authorizationIsBasic,
      authorizationMatchesConfiguredCredential: authorizationMatchesConfiguredCredential(
        request.authorization
      ),
      sentIssueSummary: request.body.includes(summary),
    }));
    assert.deepEqual(
      delivered,
      [],
      "createIssue completed a TLS handshake with an untrusted certificate and sent the issue body"
    );
    assert.equal(result.isError, true);
  });

  test("updateIssue does not send the API token to an untrusted certificate", async () => {
    const before = peer.received.length;
    const result = await callJiraTool(peer.baseUrl, "updateIssue", {
      issueKey: "TLS-1",
      summary: "updated-by-probe",
    });
    const delivered = credentialDeliveries(peer.received.slice(before));
    assert.deepEqual(
      delivered,
      [],
      "updateIssue completed a TLS handshake with an untrusted certificate and sent the Basic credential"
    );
    assert.equal(result.isError, true);
  });

  test("cleanup", async () => {
    await peer.close();
    certificate.cleanup();
  });
});
