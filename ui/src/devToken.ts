/**
 * Per-run token of `aegis-dev-vault-server`. It arrives in the URL fragment the
 * server prints and is kept per server base URL for the tab.
 */

export const DEV_TOKEN_HEADER = "X-Aegis-Dev-Token";

const PARAM = "devToken";
const STORAGE_PREFIX = "aegis.devToken:";
const TOKEN_PATTERN = /^[0-9a-f]{64}$/;

/** Holds tokens when `sessionStorage` throws; lasts until reload. */
const memory = new Map<string, string>();

/** Token in a URL fragment, or null when absent or malformed. */
export function tokenFromHash(hash: string): string | null {
  const value = new URLSearchParams(hash.replace(/^#/, "")).get(PARAM);
  return value !== null && TOKEN_PATTERN.test(value) ? value : null;
}

/** Token for this server base: a fragment token is stored first and removed from the address bar. */
export function devToken(baseUrl: string): string | null {
  const key = STORAGE_PREFIX + baseUrl;
  const fresh = tokenFromHash(location.hash);
  if (fresh !== null) {
    store(key, fresh);
    removeFromAddress();
  }
  return load(key);
}

function store(key: string, token: string): void {
  try {
    sessionStorage.setItem(key, token);
    memory.delete(key);
  } catch {
    memory.set(key, token);
  }
}

function load(key: string): string | null {
  const held = memory.get(key);
  if (held !== undefined) return held;
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

/** Drop `devToken` from the fragment; path, query and other fragment parameters stay as written. */
function removeFromAddress(): void {
  const rest = location.hash
    .replace(/^#/, "")
    .split("&")
    .filter((part) => !new URLSearchParams(part).has(PARAM))
    .join("&");
  history.replaceState(
    history.state,
    "",
    `${location.pathname}${location.search}${rest ? `#${rest}` : ""}`,
  );
}
