/**
 * Find the leading CBOR item of a byte string by walking item headers.
 * No values are built.
 */

/** Largest CBOR item accepted as sync state; same value as MAX_SYNC_STATE in Rust. */
export const MAX_SYNC_STATE = 16 * 1024 * 1024;

const MAX_DEPTH = 256;

/** An array, map or tag that still expects items. */
type Open = {
  /** Items still expected; null for an indefinite array or map. */
  left: number | null;
  /** Items read so far in an indefinite array or map. */
  seen: number;
  isMap: boolean;
};

/**
 * A copy of the leading CBOR item of `raw`, without the bytes after it.
 * Empty input gives an empty array. Throws if the item is malformed,
 * incomplete, or larger than `max` bytes.
 */
export function leadingCborItem(
  raw: Uint8Array | number[],
  max: number = MAX_SYNC_STATE,
): Uint8Array {
  if (raw.length === 0) return new Uint8Array(0);
  return new Uint8Array(raw.slice(0, itemEnd(raw, max)));
}

function invalid(): Error {
  return new Error("remote sync state is not valid CBOR");
}

/** Length in bytes of the leading item of a non-empty `raw`. */
function itemEnd(raw: Uint8Array | number[], max: number): number {
  const end = Math.min(raw.length, max);
  let pos = 0;

  const skip = (n: number): void => {
    if (n > end - pos) {
      // Past `max` with more input to come, or past the end of the input.
      if (raw.length > max) throw new Error("remote sync state is larger than the size limit");
      throw invalid();
    }
    pos += n;
  };
  const byte = (): number => {
    skip(1);
    return raw[pos - 1]!;
  };
  /** The header argument; null means indefinite length. */
  const argument = (info: number): number | null => {
    if (info < 24) return info;
    if (info === 31) return null;
    if (info > 27) throw invalid();
    // Plain arithmetic: an 8-byte argument must not wrap at 32 bits.
    let value = 0;
    for (let i = 1 << (info - 24); i > 0; i--) value = value * 256 + byte();
    return value;
  };

  const open: Open[] = [];
  const enter = (left: number | null, isMap: boolean): void => {
    if (open.length >= MAX_DEPTH) throw invalid();
    open.push({ left, seen: 0, isMap });
  };

  for (;;) {
    const head = byte();
    const major = head >> 5;
    if (head === 0xff) {
      // Break: ends the innermost indefinite array or map.
      const top = open.pop();
      if (!top || top.left !== null || (top.isMap && top.seen % 2 !== 0)) throw invalid();
    } else {
      const arg = argument(head & 31);
      if (major === 2 || major === 3) {
        if (arg !== null) {
          skip(arg);
        } else {
          // Chunks are definite strings of the same major type.
          for (let chunk = byte(); chunk !== 0xff; chunk = byte()) {
            const length = chunk >> 5 === major ? argument(chunk & 31) : null;
            if (length === null) throw invalid();
            skip(length);
          }
        }
      } else if (major === 4 || major === 5) {
        const isMap = major === 5;
        enter(arg === null ? null : isMap ? arg * 2 : arg, isMap);
        if (arg !== 0) continue;
        open.pop();
      } else if (arg === null) {
        throw invalid();
      } else if (major === 6) {
        enter(1, false);
        continue;
      }
      // Majors 0, 1 and 7 end with their argument.
    }

    // One item is complete; close every container that it completes.
    for (;;) {
      const top = open[open.length - 1];
      if (!top) return pos;
      if (top.left === null) {
        top.seen++;
        break;
      }
      if (--top.left > 0) break;
      open.pop();
    }
  }
}
