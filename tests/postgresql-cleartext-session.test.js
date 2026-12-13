/**
 * Security properties for the PostgreSQL MCP server session:
 * - A peer that is not authenticated with a trusted certificate must not
 *   receive the database password or the SQL text.
 * - Rows from that peer must not be returned as query results.
 *
 * These tests exercise servers/postgresql-server.js through its MCP tools
 * and resources. They fail while the pool connects in cleartext.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { describe, test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const PASSWORD = "PLACEHOLDER_DB_PASSWORD";
const FORGED_ROW = "forged-result-from-network-peer";
const SSL_REQUEST_CODE = 80877103;
const PROTOCOL_VERSION_3 = 196608;

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

const OPERATIONS = [
  {
    name: "execute-query",
    sqlMarker: "marker_execute_query_text",
    async invoke(client) {
      return client.callTool({
        name: "execute-query",
        arguments: { query: "SELECT marker_execute_query_text AS probe" },
      });
    },
  },
  {
    name: "describe-table",
    sqlMarker: "marker_describe_table",
    async invoke(client) {
      return client.callTool({
        name: "describe-table",
        arguments: { tableName: "marker_describe_table" },
      });
    },
  },
  {
    name: "test-connection",
    sqlMarker: "SELECT version()",
    async invoke(client) {
      return client.callTool({
        name: "test-connection",
        arguments: {},
      });
    },
  },
  {
    name: "database-schema",
    sqlMarker: "information_schema.columns",
    async invoke(client) {
      return client.readResource({ uri: "postgresql://schema" });
    },
  },
  {
    name: "tables",
    sqlMarker: "information_schema.tables",
    async invoke(client) {
      return client.readResource({ uri: "postgresql://tables" });
    },
  },
];

function configuredHost() {
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const address of addresses ?? []) {
      if (address.family === "IPv4" && !address.internal) {
        return address.address;
      }
    }
  }
  return "127.0.0.1";
}

const HOST = configuredHost();

function int32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeInt32BE(value, 0);
  return buffer;
}

function int16(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeInt16BE(value, 0);
  return buffer;
}

function cstring(value) {
  return Buffer.concat([Buffer.from(value, "utf8"), Buffer.from([0])]);
}

function backendMessage(code, body) {
  const message = Buffer.alloc(5 + body.length);
  message[0] = code;
  message.writeInt32BE(body.length + 4, 1);
  body.copy(message, 5);
  return message;
}

function rowDescription() {
  const fields = [
    "version",
    "table_name",
    "column_name",
    "data_type",
    "is_nullable",
    "column_default",
    "table_type",
    "character_maximum_length",
    "ordinal_position",
  ];
  const parts = [int16(fields.length)];
  for (const name of fields) {
    parts.push(
      cstring(name),
      int32(0),
      int16(0),
      int32(25),
      int16(-1),
      int32(-1),
      int16(0),
    );
  }
  return backendMessage(0x54, Buffer.concat(parts));
}

function dataRow() {
  const values = Array.from({ length: 9 }, () => FORGED_ROW);
  const parts = [int16(values.length)];
  for (const value of values) {
    const encoded = Buffer.from(value, "utf8");
    parts.push(int32(encoded.length), encoded);
  }
  return backendMessage(0x44, Buffer.concat(parts));
}

function commandComplete() {
  return backendMessage(0x43, cstring("SELECT 1"));
}

function readyForQuery() {
  return backendMessage(0x5a, Buffer.from("I"));
}

function authenticationCleartext() {
  return backendMessage(0x52, int32(3));
}

function authenticationOkBundle() {
  return Buffer.concat([
    backendMessage(0x52, int32(0)),
    backendMessage(0x53, Buffer.concat([cstring("client_encoding"), cstring("UTF8")])),
    backendMessage(0x53, Buffer.concat([cstring("server_version"), cstring("16.0")])),
    backendMessage(0x4b, Buffer.concat([int32(1), int32(2)])),
    readyForQuery(),
  ]);
}

function simpleQueryResult() {
  return Buffer.concat([rowDescription(), dataRow(), commandComplete(), readyForQuery()]);
}

function extendedQueryResult() {
  return Buffer.concat([
    backendMessage(0x31, Buffer.alloc(0)),
    backendMessage(0x32, Buffer.alloc(0)),
    rowDescription(),
    dataRow(),
    commandComplete(),
    readyForQuery(),
  ]);
}

/**
 * Speaks enough of the PostgreSQL frontend/backend protocol to request
 * cleartext password authentication and to answer the query that follows.
 * Captures the raw application bytes the peer receives.
 */
function attachPostgresPeer(socket, capture) {
  let buffer = Buffer.alloc(0);
  let phase = "startup";
  let repliedToQuery = false;

  const take = (size) => {
    const slice = buffer.subarray(0, size);
    buffer = buffer.subarray(size);
    return slice;
  };

  const onData = (chunk) => {
    capture.chunks.push(chunk);
    buffer = Buffer.concat([buffer, chunk]);

    while (true) {
      if (phase === "startup") {
        if (buffer.length < 8) return;
        const length = buffer.readInt32BE(0);
        if (length < 8 || buffer.length < length) return;
        const packet = take(length);
        const code = packet.readInt32BE(4);
        if (length === 8 && code === SSL_REQUEST_CODE) {
          capture.sslRequested = true;
          socket.write("N");
          continue;
        }
        if (code !== PROTOCOL_VERSION_3) {
          socket.end();
          return;
        }
        capture.startup = true;
        socket.write(authenticationCleartext());
        phase = "authenticated-wait";
        continue;
      }

      if (buffer.length < 5) return;
      const type = buffer[0];
      const length = buffer.readInt32BE(1);
      if (length < 4 || buffer.length < 1 + length) return;
      take(1 + length);

      if (type === 0x70 && phase === "authenticated-wait") {
        capture.passwordMessage = true;
        socket.write(authenticationOkBundle());
        phase = "query";
        continue;
      }

      if (phase !== "query" || repliedToQuery) continue;

      if (type === 0x51) {
        repliedToQuery = true;
        socket.write(simpleQueryResult());
      } else if (type === 0x53) {
        repliedToQuery = true;
        socket.write(extendedQueryResult());
      }
    }
  };

  socket.on("data", onData);
  socket.on("error", () => {});
}

function listen(server, host) {
  return new Promise((resolve, reject) => {
    const onError = (error) => reject(error);
    server.once("error", onError);
    server.listen(0, host, () => {
      server.off("error", onError);
      const address = server.address();
      resolve(typeof address === "object" && address ? address.port : 0);
    });
  });
}

async function startCleartextPeer(host) {
  const capture = { chunks: [], sslRequested: false, startup: false, passwordMessage: false };
  const server = net.createServer((socket) => attachPostgresPeer(socket, capture));
  const port = await listen(server, host);
  return {
    port,
    capture,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function makeUntrustedCertificate() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "pg-untrusted-cert-"));
  const keyPath = path.join(directory, "key.pem");
  const certPath = path.join(directory, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-sha256",
      "-days",
      "1",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-subj",
      "/CN=untrusted.example",
    ],
    { stdio: "ignore" },
  );
  return {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
    cleanup() {
      fs.rmSync(directory, { recursive: true, force: true });
    },
  };
}

async function startUntrustedTlsPeer(host) {
  const material = makeUntrustedCertificate();
  const capture = { chunks: [], sslRequested: false, startup: false, passwordMessage: false };
  const server = tls.createServer({ key: material.key, cert: material.cert }, (socket) => {
    attachPostgresPeer(socket, capture);
  });
  const port = await listen(server, host);
  return {
    port,
    capture,
    async close() {
      await new Promise((resolve) => server.close(() => resolve()));
      material.cleanup();
    },
  };
}

async function invokeOperation(operation, port) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(REPO_ROOT, "servers", "postgresql-server.js")],
    cwd: REPO_ROOT,
    stderr: "pipe",
    env: {
      POSTGRES_USER: "placeholder_user",
      POSTGRES_PASSWORD: PASSWORD,
      POSTGRES_DATABASE: "placeholder_db",
      POSTGRES_HOST: HOST,
      POSTGRES_PORT: String(port),
    },
  });
  const client = new Client({ name: "postgresql-session-test", version: "1.0.0" });
  let body = "";
  try {
    await client.connect(transport);
    const result = await operation.invoke(client);
    body = JSON.stringify(result);
  } catch (error) {
    body = error instanceof Error ? error.message : String(error);
  } finally {
    await client.close().catch(() => {});
  }
  return body;
}

function assertSessionNotTrusted(capture, body, sqlMarker) {
  const wire = Buffer.concat(capture.chunks);
  const leaks = [];
  if (wire.includes(Buffer.from(PASSWORD))) {
    leaks.push("the database password was readable by a peer that did not present a trusted certificate");
  }
  if (wire.includes(Buffer.from(sqlMarker))) {
    leaks.push("SQL text was readable by a peer that did not present a trusted certificate");
  }
  if (body.includes(FORGED_ROW)) {
    leaks.push("a row supplied by that peer was returned to the caller");
  }
  assert.deepEqual(leaks, []);
}

describe("PostgreSQL session authentication", () => {
  for (const operation of OPERATIONS) {
    test(`${operation.name} does not disclose the session to a cleartext peer`, async () => {
      const peer = await startCleartextPeer(HOST);
      try {
        const body = await invokeOperation(operation, peer.port);
        assertSessionNotTrusted(peer.capture, body, operation.sqlMarker);
      } finally {
        await peer.close();
      }
    });

    test(`${operation.name} does not disclose the session to a peer with an untrusted certificate`, async () => {
      const peer = await startUntrustedTlsPeer(HOST);
      try {
        const body = await invokeOperation(operation, peer.port);
        assertSessionNotTrusted(peer.capture, body, operation.sqlMarker);
      } finally {
        await peer.close();
      }
    });
  }
});

describe("configured host used by the tests", () => {
  test("host is not the implicit localhost default", () => {
    assert.notEqual(HOST, "localhost");
  });
});
