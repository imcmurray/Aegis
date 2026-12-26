/**
 * Client for the local `aegis-dev-vault-server` (real Rust crypto over HTTP CBOR).
 */

import { decodeResponse, encodeRequest } from "./cbor";
import { DEV_TOKEN_HEADER, devToken } from "./devToken";
import { loopbackBase } from "./loopback";
import type { VaultRequest, VaultResponse } from "./messages";
import type { VaultClient } from "./freenet";

const DEFAULT_BASE = "http://127.0.0.1:8787";

function resolveDevBase(): string {
  const params = new URLSearchParams(location.search);
  return params.get("devUrl") ?? params.get("dev") ?? DEFAULT_BASE;
}

export class DevVaultClient implements VaultClient {
  readonly label = "dev vault (rust)";
  /** null when the address was refused. */
  private readonly baseUrl: string | null;

  constructor(baseUrl: string = resolveDevBase()) {
    this.baseUrl = loopbackBase(baseUrl);
  }

  async request(req: VaultRequest): Promise<VaultResponse> {
    if (this.baseUrl === null) {
      return {
        type: "error",
        code: "internal",
        message: `The dev server address must be a loopback URL, such as ${DEFAULT_BASE}. Check devUrl in the page URL.`,
      };
    }
    const body = encodeRequest(req);
    const headers: Record<string, string> = { "Content-Type": "application/cbor" };
    const token = devToken(this.baseUrl);
    if (token) headers[DEV_TOKEN_HEADER] = token;
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/v1/vault`, {
        method: "POST",
        headers,
        body: body as BodyInit,
      });
    } catch (e) {
      return {
        type: "error",
        code: "internal",
        message: `dev server unreachable at ${this.baseUrl} (${e instanceof Error ? e.message : String(e)}). Run: cargo run -p aegis-dev-vault-server`,
      };
    }

    if (res.status === 401) {
      return {
        type: "error",
        code: "internal",
        message:
          "dev server needs the token for this run. Open the UI URL printed by aegis-dev-vault-server.",
      };
    }

    const buf = new Uint8Array(await res.arrayBuffer());
    try {
      return decodeResponse(buf);
    } catch (e) {
      const text = new TextDecoder().decode(buf);
      return {
        type: "error",
        code: "internal",
        message: `bad response (${res.status}): ${text || String(e)}`,
      };
    }
  }

  static async probe(baseUrl: string = DEFAULT_BASE): Promise<boolean> {
    const base = loopbackBase(baseUrl);
    if (base === null) return false;
    try {
      const res = await fetch(`${base}/health`, { method: "GET" });
      return res.ok;
    } catch {
      return false;
    }
  }
}
