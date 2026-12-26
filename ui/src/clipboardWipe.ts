/**
 * Copy to the clipboard and clear it again after a delay.
 *
 * The timed clear compares first when the clipboard can be read, and writes an
 * empty string without comparing when it cannot. If the write fails, the clear
 * waits for the next click or key press.
 *
 * No DOM globals: everything browser-specific is injected.
 */

/** The parts of navigator.clipboard used here; either method may be missing. */
export interface ClipboardAccess {
  readText?: () => Promise<string>;
  writeText?: (text: string) => Promise<void>;
}

export interface ClipboardWipeDeps {
  /** Looked up at each use. Undefined when the Clipboard API is unavailable. */
  clipboard: () => ClipboardAccess | undefined;
  /** Synchronous copy through a selected textarea; true on success. */
  legacyCopy: (value: string) => boolean;
  /** Where the next click / key press is listened for (window in the app). */
  events: Pick<EventTarget, "addEventListener" | "removeEventListener">;
  /** true: show the notice. false: remove it. */
  onPending: (pending: boolean) => void;
  /** Delay between a successful copy and the timed clear. */
  delayMs: number;
}

export interface ClipboardWiper {
  /** Copy a value and schedule the timed clear. Resolves false if the copy failed. Never rejects. */
  copy(value: string): Promise<boolean>;
}

/** Shown while the clear is waiting for a click or key press. */
export const CLIPBOARD_PENDING_NOTICE =
  "The clipboard could not be cleared automatically. Click or press any key to clear it.";

export function createClipboardWiper(deps: ClipboardWipeDeps): ClipboardWiper {
  /** Counts successful copies; a clear belongs to one of them. */
  let generation = 0;
  /** The copied value, kept only until the timed clear has compared it. */
  let copied: string | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let pending = false;
  let attempting = false;
  /** Settles when the last queued write is done; null when none is running. */
  let running: Promise<void> | null = null;

  /** Run clipboard writes one at a time; starts synchronously when idle. */
  function exclusive<T>(op: () => Promise<T>): Promise<T> {
    const result = running ? running.then(op) : op();
    const done = () => {
      if (running === tail) running = null;
    };
    const tail: Promise<void> = result.then(done, done);
    running = tail;
    return result;
  }

  async function tryWrite(text: string): Promise<boolean> {
    try {
      const clipboard = deps.clipboard();
      if (!clipboard?.writeText) return false;
      await clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }

  function tryLegacyCopy(text: string): boolean {
    try {
      return deps.legacyCopy(text);
    } catch {
      return false;
    }
  }

  function onInteraction(): void {
    if (attempting) return;
    attempting = true;
    const own = generation;
    void exclusive(async () => {
      try {
        if (own !== generation) return;
        let ok = await tryWrite("");
        // A textarea copy of an empty selection does nothing, so use a space.
        if (!ok && own === generation) ok = tryLegacyCopy(" ");
        if (ok && own === generation) leavePending();
      } finally {
        attempting = false;
      }
    });
  }

  function enterPending(): void {
    pending = true;
    // Capture phase: handlers that stop propagation do not hide the event.
    deps.events.addEventListener("click", onInteraction, { capture: true });
    deps.events.addEventListener("keydown", onInteraction, { capture: true });
    deps.onPending(true);
  }

  function leavePending(): void {
    if (!pending) return;
    pending = false;
    deps.events.removeEventListener("click", onInteraction, { capture: true });
    deps.events.removeEventListener("keydown", onInteraction, { capture: true });
    deps.onPending(false);
  }

  async function timedClear(own: number): Promise<void> {
    let current: string | undefined;
    let read = false;
    // Outside the write queue: a read can stay unanswered behind a prompt.
    try {
      const clipboard = deps.clipboard();
      if (clipboard?.readText) {
        current = await clipboard.readText();
        read = true;
      }
    } catch {
      read = false;
    }
    if (own !== generation) return;
    await exclusive(async () => {
      if (own !== generation) return;
      const changed = read && current !== copied;
      copied = null;
      if (changed) return;
      if (!(await tryWrite("")) && own === generation) enterPending();
    });
  }

  return {
    copy(value: string): Promise<boolean> {
      return exclusive(async () => {
        if (!(await tryWrite(value)) && !tryLegacyCopy(value)) return false;
        generation += 1;
        const own = generation;
        if (timer !== null) clearTimeout(timer);
        leavePending();
        copied = value;
        timer = setTimeout(() => {
          timer = null;
          void timedClear(own);
        }, deps.delayMs);
        return true;
      });
    },
  };
}
