/**
 * Loopback address checks for the dev server and node addresses taken from the
 * page URL. Pure helpers: no DOM and no build flag.
 */

/** A parsed hostname: `localhost`, 127.0.0.0/8 or `[::1]`. */
const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/;

function parse(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

const isLoopback = (url: URL): boolean =>
  LOOPBACK.test(url.hostname) && !url.username && !url.password;

/** Normalised http(s) base URL without a trailing slash, or null unless it is an absolute loopback URL. */
export function loopbackBase(value: string): string | null {
  const url = parse(value);
  if (!url || (url.protocol !== "http:" && url.protocol !== "https:")) return null;
  if (!isLoopback(url) || url.search || url.hash) return null;
  return url.origin + url.pathname.replace(/\/+$/, "");
}

/** `host[:port]` of a peer address, or null unless the host is loopback. */
export function loopbackHost(value: string): string | null {
  const url = parse(`ws://${value.replace(/^wss?:\/\//i, "")}`);
  return url && isLoopback(url) ? url.host : null;
}
