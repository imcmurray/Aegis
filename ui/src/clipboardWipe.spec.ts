/**
 * Clipboard copy and clear. Run with `npm run test:cbor`.
 *
 * Timers are replaced by a manual clock, so no test depends on real delays.
 */

import { CLIPBOARD_PENDING_NOTICE, createClipboardWiper } from "./clipboardWipe";
import type { ClipboardAccess } from "./clipboardWipe";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

function same(actual: unknown, expected: unknown, msg: string): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  assert(a === e, `${msg}: expected ${e}, got ${a}`);
}

type Fs = { readFileSync(p: URL, enc: "utf8"): string };
type Proc = {
  exit(c: number): void;
  on(event: string, cb: (reason: unknown) => void): void;
};
const proc = (globalThis as unknown as { process: Proc }).process;

/* ---------- manual clock ---------- */

const DELAY = 30_000;
const realSetTimeout = globalThis.setTimeout;
let now = 0;
let nextId = 1;
const timers = new Map<number, { at: number; fn: () => void }>();

function installClock(): void {
  now = 0;
  timers.clear();
  const g = globalThis as unknown as Record<string, unknown>;
  g.setTimeout = (fn: () => void, ms = 0) => {
    const id = nextId++;
    timers.set(id, { at: now + ms, fn });
    return id;
  };
  g.clearTimeout = (id: number) => {
    timers.delete(id);
  };
}

/** Let all queued promise work run. */
async function settle(): Promise<void> {
  for (let i = 0; i < 3; i++) await new Promise<void>((r) => realSetTimeout(r, 0));
}

async function advance(ms: number): Promise<void> {
  await settle();
  const end = now + ms;
  for (;;) {
    const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
    if (!due) break;
    timers.delete(due[0]);
    now = due[1].at;
    due[1].fn();
    await settle();
  }
  now = end;
}

/* ---------- fakes ---------- */

type Mode = "ok" | "reject" | "throw" | "missing";

interface Deferred<T> {
  promise: Promise<T>;
  resolve(v: T): void;
  reject(e: unknown): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}

interface Listener {
  type: string;
  fn: unknown;
  capture: boolean;
}

function harness() {
  const h = {
    content: "",
    read: "ok" as Mode,
    write: "ok" as Mode,
    noApi: false,
    legacyOk: false,
    reads: 0,
    /** Every writeText call, whether it succeeded or not. */
    writes: [] as string[],
    legacy: [] as string[],
    pending: [] as boolean[],
    listeners: [] as Listener[],
    /** One-shot overrides for the next calls. */
    heldReads: [] as Deferred<string>[],
    heldWrites: [] as Deferred<void>[],
    target: new EventTarget(),
  };

  const clipboard = {
    get readText(): (() => Promise<string>) | undefined {
      if (h.read === "missing") return undefined;
      return function (this: unknown): Promise<string> {
        assert(this === clipboard, "readText is called on the clipboard object");
        h.reads++;
        const held = h.heldReads.shift();
        if (held) return held.promise;
        if (h.read === "throw") throw new Error("read throws");
        if (h.read === "reject") return Promise.reject(new Error("read refused"));
        return Promise.resolve(h.content);
      };
    },
    get writeText(): ((text: string) => Promise<void>) | undefined {
      if (h.write === "missing") return undefined;
      return function (this: unknown, text: string): Promise<void> {
        assert(this === clipboard, "writeText is called on the clipboard object");
        h.writes.push(text);
        const held = h.heldWrites.shift();
        if (held) {
          return held.promise.then(() => {
            h.content = text;
          });
        }
        if (h.write === "throw") throw new Error("write throws");
        if (h.write === "reject") return Promise.reject(new Error("write refused"));
        h.content = text;
        return Promise.resolve();
      };
    },
  };

  const wiper = createClipboardWiper({
    clipboard: (): ClipboardAccess | undefined => (h.noApi ? undefined : clipboard),
    legacyCopy: (value) => {
      h.legacy.push(value);
      if (h.legacyOk) h.content = value;
      return h.legacyOk;
    },
    events: {
      addEventListener: (
        type: string,
        fn: EventListenerOrEventListenerObject | null,
        opts?: boolean | AddEventListenerOptions,
      ) => {
        const capture = typeof opts === "boolean" ? opts : !!opts?.capture;
        h.listeners.push({ type, fn, capture });
        h.target.addEventListener(type, fn, opts);
      },
      removeEventListener: (
        type: string,
        fn: EventListenerOrEventListenerObject | null,
        opts?: boolean | EventListenerOptions,
      ) => {
        const capture = typeof opts === "boolean" ? opts : !!opts?.capture;
        const i = h.listeners.findIndex(
          (l) => l.type === type && l.fn === fn && l.capture === capture,
        );
        if (i >= 0) h.listeners.splice(i, 1);
        h.target.removeEventListener(type, fn, opts);
      },
    },
    onPending: (p) => h.pending.push(p),
    delayMs: DELAY,
  });

  const fire = async (type: "click" | "keydown"): Promise<Event> => {
    const ev = new Event(type, { cancelable: true, bubbles: true });
    h.target.dispatchEvent(ev);
    await settle();
    return ev;
  };

  /** Copy, then refuse read and write so the timed clear ends up pending. */
  const toPending = async (value = "s3cret"): Promise<void> => {
    assert(await wiper.copy(value), "setup copy succeeds");
    h.read = "reject";
    h.write = "reject";
    await advance(DELAY);
    same(h.pending, [true], "setup reaches the pending state");
    h.writes.length = 0;
    h.legacy.length = 0;
  };

  return { h, wiper, fire, toPending };
}

/* ---------- tests ---------- */

const tests: [string, () => Promise<void>][] = [];
const test = (name: string, fn: () => Promise<void>) => tests.push([name, fn]);

test("copy writes the value synchronously when idle and clears only after delayMs", async () => {
  const { h, wiper } = harness();
  const p = wiper.copy("s3cret");
  same(h.writes, ["s3cret"], "writeText called in the same turn");
  assert(await p, "resolves true");
  await advance(DELAY - 1);
  same(h.writes, ["s3cret"], "nothing before the delay");
  same(h.reads, 0, "no read before the delay");
  await advance(1);
  same(h.writes, ["s3cret", ""], "cleared at the delay");
});

test("copy falls back to legacyCopy when writeText is missing, rejects or throws", async () => {
  for (const mode of ["missing", "reject", "throw"] as Mode[]) {
    const { h, wiper } = harness();
    h.write = mode;
    h.legacyOk = true;
    assert(await wiper.copy("v"), `${mode}: resolves true`);
    same(h.legacy, ["v"], `${mode}: legacy copy`);
    same(timers.size, 1, `${mode}: one timer`);
    timers.clear();
  }
});

test("AC1 read allowed and unchanged: one empty write, no notice", async () => {
  const { h, wiper } = harness();
  await wiper.copy("s3cret");
  await advance(DELAY * 3);
  same(h.writes, ["s3cret", ""], "writes");
  same(h.content, "", "content");
  same(h.pending, [], "notice");
  same(h.listeners.length, 0, "listeners");
});

test("AC2 read allowed and different: nothing written", async () => {
  for (const other of ["something else", ""]) {
    const { h, wiper } = harness();
    await wiper.copy("s3cret");
    h.content = other;
    await advance(DELAY * 3);
    same(h.writes, ["s3cret"], "no clear");
    same(h.content, other, "content kept");
    same(h.pending, [], "notice");
  }
});

for (const [name, mode] of [
  ["AC3 readText rejects", "reject"],
  ["AC4 readText missing", "missing"],
  ["AC16 readText throws", "throw"],
] as [string, Mode][]) {
  test(`${name}: clears without comparing`, async () => {
    const { h, wiper } = harness();
    await wiper.copy("s3cret");
    h.read = mode;
    h.content = "something else";
    await advance(DELAY);
    same(h.writes, ["s3cret", ""], "writes");
    same(h.pending, [], "notice");
  });
}

test("AC5 read and write refused: pending once, no legacyCopy, capture listeners", async () => {
  for (const write of ["reject", "throw", "missing"] as Mode[]) {
    const { h, wiper } = harness();
    await wiper.copy("s3cret");
    h.read = "reject";
    h.write = write;
    h.legacyOk = true;
    await advance(DELAY * 3);
    same(h.pending, [true], `${write}: pending once`);
    same(h.legacy, [], `${write}: no legacy copy from the timer`);
    same(
      h.listeners.map((l) => `${l.type}:${l.capture}`).sort(),
      ["click:true", "keydown:true"],
      `${write}: listeners`,
    );
  }
});

test("read matches but write fails: pending state", async () => {
  const { h, wiper } = harness();
  await wiper.copy("s3cret");
  h.write = "reject";
  await advance(DELAY);
  same(h.pending, [true], "pending");
});

test("AC6 click or keydown clears once and ends the pending state", async () => {
  for (const [first, later] of [
    ["click", "keydown"],
    ["keydown", "click"],
  ] as const) {
    const { h, fire, toPending } = harness();
    await toPending();
    h.write = "ok";
    const ev = await fire(first);
    assert(!ev.defaultPrevented, "preventDefault not called");
    assert(!ev.cancelBubble, "stopPropagation not called");
    same(h.writes, [""], `${first}: write`);
    same(h.content, "", `${first}: content`);
    same(h.pending, [true, false], `${first}: notice`);
    same(h.listeners.length, 0, `${first}: listeners`);
    await fire(later);
    await fire(first);
    same(h.writes, [""], `${first}: no further writes`);
    same(h.legacy, [], `${first}: no legacy copy`);
  }
});

test("AC7 write still failing: legacyCopy with a space ends the pending state", async () => {
  for (const write of ["reject", "throw", "missing"] as Mode[]) {
    const { h, fire, toPending } = harness();
    await toPending();
    h.write = write;
    h.legacyOk = true;
    await fire("click");
    same(h.legacy, [" "], `${write}: legacy`);
    same(h.content, " ", `${write}: content`);
    same(h.pending, [true, false], `${write}: notice`);
    same(h.listeners.length, 0, `${write}: listeners`);
    await fire("keydown");
    same(h.legacy, [" "], `${write}: nothing more`);
  }
});

test("AC8 both failing keeps the notice; a later interaction clears", async () => {
  const { h, fire, toPending } = harness();
  await toPending();
  await fire("click");
  await fire("keydown");
  same(h.writes, ["", ""], "each interaction tries again");
  same(h.legacy, [" ", " "], "fallback each time");
  same(h.pending, [true], "still pending");
  same(h.listeners.length, 2, "listeners stay");
  h.write = "ok";
  await fire("click");
  same(h.pending, [true, false], "cleared");
  same(h.listeners.length, 0, "listeners gone");
});

test("events during a running attempt start no second attempt", async () => {
  const { h, fire, toPending } = harness();
  await toPending();
  h.write = "ok";
  const held = deferred<void>();
  h.heldWrites.push(held);
  await fire("keydown");
  await fire("click");
  await fire("keydown");
  same(h.writes, [""], "one attempt");
  same(h.pending, [true], "still pending while writing");
  held.resolve();
  await settle();
  same(h.pending, [true, false], "done");
  same(h.writes, [""], "still one attempt");
});

test("AC9 readText is not called by an interaction", async () => {
  const { h, fire, toPending } = harness();
  await toPending();
  h.read = "ok";
  const before = h.reads;
  await fire("click");
  h.write = "ok";
  await fire("keydown");
  same(h.reads, before, "reads");
});

test("AC10 no Clipboard API: legacy copy, pending, legacy clear", async () => {
  const { h, wiper, fire } = harness();
  h.noApi = true;
  h.legacyOk = true;
  assert(await wiper.copy("s3cret"), "resolves true");
  await advance(DELAY);
  same(h.pending, [true], "pending");
  same(h.legacy, ["s3cret"], "no legacy copy from the timer");
  await fire("click");
  same(h.legacy, ["s3cret", " "], "clear");
  same(h.content, " ", "content");
  same(h.pending, [true, false], "notice");
});

test("AC11 a second copy restarts the delay and only one clear happens", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  await advance(DELAY - 10);
  await wiper.copy("second");
  await advance(DELAY - 1);
  same(h.writes, ["first", "second"], "no clear yet");
  await advance(1);
  same(h.writes, ["first", "second", ""], "one clear");
  await advance(DELAY * 2);
  same(h.writes, ["first", "second", ""], "no more");
  same(h.reads, 1, "one read");
});

test("AC12 copy while pending removes notice and listeners and reschedules", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  h.read = "reject";
  h.write = "reject";
  await advance(DELAY);
  h.write = "ok";
  assert(await wiper.copy("second"), "resolves true");
  same(h.pending, [true, false], "notice removed");
  same(h.listeners.length, 0, "listeners removed");
  h.writes.length = 0;
  await advance(DELAY - 1);
  same(h.writes, [], "not early");
  await advance(1);
  same(h.writes, [""], "new timed clear");
});

test("AC13 interaction then copy in one turn, slow clear: new value wins", async () => {
  for (const event of ["click", "keydown"]) {
    const { h, wiper, toPending } = harness();
    await toPending();
    h.write = "ok";
    const held = deferred<void>();
    h.heldWrites.push(held);
    h.target.dispatchEvent(new Event(event));
    const p = wiper.copy("new");
    await settle();
    same(h.writes, [""], "copy waits for the clear write");
    held.resolve();
    assert(await p, "resolves true");
    await settle();
    same(h.content, "new", "last value");
    same(h.pending, [true, false], "notice removed");
    same(h.listeners.length, 0, "listeners removed");
  }
});

test("AC13 interaction then copy, failing clear with legacy fallback: new value wins", async () => {
  for (const noApi of [false, true]) {
    for (const legacyOk of [true, false]) {
      const { h, wiper, toPending } = harness();
      await toPending();
      h.legacyOk = legacyOk;
      h.noApi = noApi;
      const held = deferred<void>();
      if (!noApi) h.heldWrites.push(held);
      h.target.dispatchEvent(new Event("click"));
      const p = wiper.copy("new");
      h.write = "ok";
      if (!noApi) held.reject(new Error("late failure"));
      const ok = await p;
      await settle();
      if (noApi && !legacyOk) {
        assert(!ok, "no way to copy");
        continue;
      }
      assert(ok, "resolves true");
      same(h.content, "new", `noApi=${noApi} legacyOk=${legacyOk}: last value`);
      same(h.listeners.length, 0, "listeners removed");
    }
  }
});

test("AC14 a read that settles late does not affect a newer copy", async () => {
  for (const settleWith of ["match", "differ", "reject"]) {
    const { h, wiper } = harness();
    await wiper.copy("first");
    const held = deferred<string>();
    h.heldReads.push(held);
    await advance(DELAY);
    assert(await wiper.copy("second"), "newer copy resolves");
    h.write = "reject";
    if (settleWith === "reject") held.reject(new Error("late"));
    else held.resolve(settleWith === "match" ? "first" : "zzz");
    await settle();
    same(h.writes, ["first", "second"], `${settleWith}: no write`);
    same(h.pending, [], `${settleWith}: no notice`);
    h.write = "ok";
    await advance(DELAY);
    same(h.writes, ["first", "second", ""], `${settleWith}: newer clear still runs`);
  }
});

test("AC14 a read that never settles does not stop a newer copy", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  h.heldReads.push(deferred<string>());
  await advance(DELAY);
  let result: boolean | undefined;
  void wiper.copy("second").then((r) => (result = r));
  same(h.writes, ["first", "second"], "writes synchronously");
  await settle();
  same(result, true, "resolved");
  await advance(DELAY);
  same(h.writes, ["first", "second", ""], "its own clear runs");
});

test("a clear write that fails after a newer copy was requested leaves no notice", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  const held = deferred<void>();
  h.heldWrites.push(held);
  await advance(DELAY);
  const p = wiper.copy("second");
  held.reject(new Error("late failure"));
  assert(await p, "resolves true");
  await settle();
  same(h.content, "second", "content");
  same(h.listeners.length, 0, "no listeners");
  assert(h.pending[h.pending.length - 1] !== true, "notice not left showing");
});

test("a timed clear that comes due during a copy waits and then writes nothing", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  const held = deferred<void>();
  h.heldWrites.push(held);
  const p = wiper.copy("second");
  await advance(DELAY);
  same(h.writes, ["first", "second"], "clear waits");
  held.resolve();
  assert(await p, "resolves true");
  await settle();
  same(h.writes, ["first", "second"], "older clear writes nothing");
  same(h.content, "second", "content");
});

test("AC15 failed copy resolves false and schedules nothing", async () => {
  for (const write of ["reject", "throw", "missing"] as Mode[]) {
    const { h, wiper } = harness();
    h.write = write;
    same(await wiper.copy("v"), false, `${write}: result`);
    same(timers.size, 0, `${write}: no timer`);
    same(h.pending, [], `${write}: no notice`);
  }
});

test("AC15 failed copy leaves an earlier timer as it was", async () => {
  const { h, wiper } = harness();
  await wiper.copy("first");
  await advance(DELAY - 10);
  h.write = "reject";
  same(await wiper.copy("second"), false, "result");
  h.write = "ok";
  h.writes.length = 0;
  await advance(10);
  same(h.writes, [""], "earlier clear runs on time and still compares to first");
});

test("AC15 failed copy leaves an existing pending clear pending", async () => {
  const { h, wiper, fire, toPending } = harness();
  await toPending();
  same(await wiper.copy("second"), false, "result");
  same(h.pending, [true], "still pending");
  same(h.listeners.length, 2, "listeners");
  h.write = "ok";
  await fire("click");
  same(h.pending, [true, false], "clears later");
});

test("AC16 a throwing legacyCopy makes copy resolve false", async () => {
  const listeners = new EventTarget();
  const wiper = createClipboardWiper({
    clipboard: () => undefined,
    legacyCopy: () => {
      throw new Error("legacy throws");
    },
    events: listeners,
    onPending: () => {},
    delayMs: DELAY,
  });
  same(await wiper.copy("v"), false, "resolves false");
});

test("notice text", async () => {
  same(
    CLIPBOARD_PENDING_NOTICE,
    "The clipboard could not be cleared automatically. Click or press any key to clear it.",
    "text",
  );
});

/* ---------- source checks ---------- */

async function readSource(file: string): Promise<string> {
  const fsName: string = "node:fs";
  const fs = (await import(/* @vite-ignore */ fsName)) as Fs;
  return fs.readFileSync(new URL(file, import.meta.url), "utf8");
}

function functionSource(source: string, name: string): string {
  const start = source.indexOf(`function ${name}(`);
  assert(start >= 0, `main.ts has ${name}`);
  const end = source.indexOf("\n}\n", start);
  assert(end > start, `${name} has an end`);
  return source.slice(start, end + 3);
}

/** Compile one function of main.ts and run it against fake globals. */
async function loadFunction<F>(name: string, globals: Record<string, unknown>): Promise<F> {
  const tsName: string = "typescript";
  const mod = (await import(/* @vite-ignore */ tsName)) as {
    default: { transpileModule(src: string, o: object): { outputText: string } };
  };
  const source = functionSource(await readSource("./main.ts"), name);
  const js = mod.default.transpileModule(source, {
    compilerOptions: { target: 99 },
  }).outputText;
  const factory = new Function(...Object.keys(globals), `${js}\nreturn ${name};`);
  return factory(...Object.values(globals)) as F;
}

test("AC17 main.ts uses the module and no direct clipboard calls", async () => {
  const mainTs = await readSource("./main.ts");
  const imported = /import\s*\{([^}]*)\}\s*from\s*"\.\/clipboardWipe"/.exec(mainTs);
  assert(imported, "main.ts imports clipboardWipe");
  const rest = mainTs.replace(imported[0], "");
  for (const name of ["createClipboardWiper", "CLIPBOARD_PENDING_NOTICE"]) {
    assert(imported[1].includes(name), `imports ${name}`);
    assert(rest.includes(name), `uses ${name}`);
  }
  assert(!/navigator\s*\.\s*clipboard\s*\??\.\s*(readText|writeText)/.test(mainTs), "direct call");
  assert(!/clipboardClearTimer|lastCopiedSecret/.test(mainTs), "old state removed");
  const moduleTs = await readSource("./clipboardWipe.ts");
  assert(!/from\s*"\.\/main"/.test(moduleTs), "no import from main");
  assert(!/\b(document|window|navigator)\.\w+\(/.test(moduleTs), "no DOM globals");
  assert(!/console\./.test(moduleTs), "no console output");
});

test("edge 12 copyViaTextarea gives focus back, on success and failure", async () => {
  for (const outcome of ["success", "false", "throw"]) {
    for (const connected of [true, false]) {
      const log: string[] = [];
      let active: unknown;
      const field = {
        isConnected: connected,
        focus: (o?: { preventScroll?: boolean }) => {
          active = field;
          log.push(`field:${!!o?.preventScroll}`);
        },
      };
      active = field;
      const area = {
        value: "",
        style: {} as Record<string, string>,
        setAttribute: () => {},
        focus: () => {
          active = area;
        },
        select: () => {},
        setSelectionRange: () => {},
        remove: () => log.push("removed"),
      };
      const document = {
        get activeElement() {
          return active;
        },
        createElement: () => area,
        body: {
          appendChild: () => {},
          append: () => {},
          removeChild: () => log.push("removed"),
        },
        execCommand: () => {
          if (outcome === "throw") throw new Error("no");
          return outcome === "success";
        },
      };
      class HTMLElement {}
      Object.setPrototypeOf(field, HTMLElement.prototype);
      const copy = await loadFunction<(v: string) => boolean>("copyViaTextarea", {
        document,
        HTMLElement,
        el: () => area,
      });
      same(copy("v"), outcome === "success", `${outcome}: result`);
      same(
        log,
        connected ? ["removed", "field:true"] : ["removed"],
        `${outcome}, connected=${connected}: focus`,
      );
    }
  }
});

test("edge 13 notice: one status element on body, removed when done", async () => {
  type Node = { attrs: Record<string, string>; remove(): void };
  const body: Node[] = [];
  const document = {
    querySelector: (sel: string) => {
      assert(sel === ".clipboard-notice", "selector");
      return body[0] ?? null;
    },
    body: {
      append: (n: Node) => body.push(n),
      appendChild: (n: Node) => body.push(n),
    },
  };
  const el = (_tag: string, attrs: Record<string, string>): Node => {
    const node: Node = { attrs, remove: () => void body.splice(body.indexOf(node), 1) };
    return node;
  };
  const show = await loadFunction<(p: boolean) => void>("showClipboardNotice", {
    document,
    el,
    CLIPBOARD_PENDING_NOTICE,
  });
  show(true);
  show(true);
  same(
    body.map((n) => n.attrs),
    [{ class: "clipboard-notice", role: "status", text: CLIPBOARD_PENDING_NOTICE }],
    "one notice",
  );
  show(false);
  same(body.length, 0, "removed");
});

test("edge 13 styles: fixed notice above the modal overlay", async () => {
  const css = await readSource("./styles.css");
  const block = /\.clipboard-notice\s*\{([^}]*)\}/.exec(css);
  assert(block, "rule exists");
  assert(/position:\s*fixed/.test(block[1]), "fixed, so independent of scroll");
  const z = Number(/z-index:\s*(\d+)/.exec(block[1])?.[1]);
  const modal = /\.modal-overlay\s*\{[^}]*z-index:\s*(\d+)/.exec(css);
  assert(modal, "modal overlay has a z-index");
  assert(z > Number(modal[1]), `z-index ${z} is above the modal's ${modal[1]}`);
});

test("AC21 test:cbor runs this spec", async () => {
  const pkg = JSON.parse(await readSource("../package.json")) as {
    scripts: Record<string, string>;
  };
  assert(
    pkg.scripts["test:cbor"].endsWith("&& npx tsx src/clipboardWipe.spec.ts"),
    "appended to test:cbor",
  );
});

async function main(): Promise<void> {
  const unhandled: unknown[] = [];
  proc.on("unhandledRejection", (e) => unhandled.push(e));
  const failed: string[] = [];
  let finished = false;
  // A test that hangs must not let the process end with status 0.
  proc.on("exit", () => {
    if (!finished) {
      console.error("clipboardWipe.spec: a test did not finish");
      proc.exit(1);
    }
  });

  for (const [name, fn] of tests) {
    installClock();
    const before = unhandled.length;
    try {
      await fn();
      await settle();
      assert(unhandled.length === before, `AC16 unhandled rejection: ${unhandled[before]}`);
    } catch (e) {
      failed.push(name);
      console.error(`FAIL ${name}\n  ${(e as Error).message}`);
    }
  }
  finished = true;
  if (failed.length) throw new Error(`${failed.length} of ${tests.length} tests failed`);
  console.log(`clipboardWipe.spec: ok (${tests.length} tests)`);
}

void main().catch((e) => {
  console.error(e);
  proc.exit(1);
});
