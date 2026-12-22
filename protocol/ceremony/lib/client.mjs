// HTTP client of the ceremony server.
import { createWriteStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

export class ServerError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function client(baseUrl, password) {
  const base = baseUrl.replace(/\/+$/, "");
  const headers = { authorization: `Bearer ${password}` };

  async function call(method, path, body, extra = {}) {
    let response;
    try {
      response = await fetch(base + path, { method, headers: { ...headers, ...extra }, body });
    } catch (error) {
      throw new ServerError(0, "unreachable", `cannot reach ${base}: ${error.cause?.message ?? error.message}`);
    }
    if (!response.ok) {
      const failure = await response.json().catch(() => ({}));
      throw new ServerError(response.status, failure.error ?? "http", failure.message ?? `HTTP ${response.status}`);
    }
    return response;
  }
  const json = (body) => [JSON.stringify(body), { "content-type": "application/json" }];

  return {
    status: async () => (await call("GET", "/status")).json(),
    ceremony: async () => (await call("GET", "/ceremony")).json(),
    attestation: async (index) => (await call("GET", `/attestation/${index}`)).json(),
    lease: async (name, email) => (await call("POST", "/lease", ...json({ name, email }))).json(),
    commit: async (lease, contributionHashes) =>
      (await call("POST", `/commit/${lease}`, ...json({ contribution_hashes: contributionHashes }))).json(),
    upload: async (lease, circuit, path) =>
      (await call("PUT", `/upload/${lease}/${circuit}`, await readFile(path), {
        "content-type": "application/octet-stream",
      })).json(),
    async download(path, destination) {
      const response = await call("GET", path);
      await pipeline(Readable.fromWeb(response.body), createWriteStream(destination));
    },
  };
}
