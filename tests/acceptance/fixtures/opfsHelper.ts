// A helper worker of the web engine stand. It reads and writes the origin's
// private file system the way a test needs, while no engine worker holds the
// files. The engine's storage (`opfs-sahpool` of sqlite-wasm-vfs 0.3.0) keeps
// every file in a slot under `.opaque/`: a 4096-byte header with the NUL-padded
// name (512 bytes) and the big-endian open flags (4 bytes), then the file's
// bytes. The pool's `.lock` beside them is not a slot.
const HEADER = 4096;
const NAME = 512;
// SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MAIN_JOURNAL
const JOURNAL_FLAGS = 0x2 | 0x4 | 0x800;
const PAGE = 4096;
const SECTOR = 512;

type Directory = FileSystemDirectoryHandle & { entries(): AsyncIterable<[string, FileSystemHandle]> };
type SyncHandle = {
  read(buffer: Uint8Array, options?: { at: number }): number;
  write(buffer: Uint8Array, options?: { at: number }): number;
  truncate(size: number): void;
  getSize(): number;
  flush(): void;
  close(): void;
};

async function directory(path: string, create = false): Promise<Directory | null> {
  let current = (await navigator.storage.getDirectory()) as Directory;
  for (const part of path.split("/").filter(Boolean)) {
    try {
      current = (await current.getDirectoryHandle(part, { create })) as Directory;
    } catch (error) {
      if ((error as DOMException).name === "NotFoundError") return null;
      throw error;
    }
  }
  return current;
}

async function file(path: string, create = false): Promise<FileSystemFileHandle | null> {
  const parts = path.split("/").filter(Boolean);
  const name = parts.pop()!;
  const parent = await directory(parts.join("/"), create);
  if (!parent) return null;
  try {
    return await parent.getFileHandle(name, { create });
  } catch (error) {
    if ((error as DOMException).name === "NotFoundError") return null;
    throw error;
  }
}

// A worker that was just ended may still hold a file for a moment.
async function syncHandle(handle: FileSystemFileHandle): Promise<SyncHandle> {
  for (let attempt = 0; ; attempt++) {
    try {
      return (await (handle as unknown as { createSyncAccessHandle(): Promise<SyncHandle> }).createSyncAccessHandle());
    } catch (error) {
      if (attempt >= 50) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function bytes(handle: FileSystemFileHandle): Promise<Uint8Array> {
  const access = await syncHandle(handle);
  try {
    const data = new Uint8Array(access.getSize());
    access.read(data, { at: 0 });
    return data;
  } finally {
    access.close();
  }
}

async function overwrite(handle: FileSystemFileHandle, data: Uint8Array, at = 0, truncate = true) {
  const access = await syncHandle(handle);
  try {
    access.write(data, { at });
    if (truncate) access.truncate(at + data.length);
    access.flush();
  } finally {
    access.close();
  }
}

async function* walk(dir: Directory, prefix = ""): AsyncGenerator<[string, FileSystemFileHandle]> {
  const entries: [string, FileSystemHandle][] = [];
  for await (const entry of dir.entries()) entries.push(entry);
  entries.sort(([a], [b]) => a.localeCompare(b));
  for (const [name, entry] of entries) {
    if (entry.kind === "directory") yield* walk(entry as Directory, `${prefix}${name}/`);
    else yield [`${prefix}${name}`, entry as FileSystemFileHandle];
  }
}

const hex = (data: ArrayBuffer | Uint8Array) =>
  Array.from(new Uint8Array(data), (byte) => byte.toString(16).padStart(2, "0")).join("");

// The pool may keep a name with a leading slash; the tests name files without one.
const sameName = (stored: string, name: string) => stored.replace(/^\//, "") === name;

function header(data: Uint8Array): { name: string; flags: number } {
  if (data.length < HEADER) return { name: "", flags: 0 };
  const end = data.subarray(0, NAME).indexOf(0);
  const name = new TextDecoder().decode(data.subarray(0, end < 0 ? NAME : end));
  return { name, flags: new DataView(data.buffer, data.byteOffset).getUint32(NAME) };
}

const SLOTS = ".opaque";

async function slots(path: string) {
  const dir = await directory(`${path}/${SLOTS}`);
  if (!dir) return [];
  const found = [];
  for await (const [file, handle] of walk(dir)) {
    const data = await bytes(handle);
    found.push({ file, ...header(data), dataSize: Math.max(0, data.length - HEADER) });
  }
  return found;
}

async function slotData(path: string, name: string): Promise<Uint8Array> {
  const dir = await directory(`${path}/${SLOTS}`);
  if (dir) {
    for await (const [, handle] of walk(dir)) {
      const data = await bytes(handle);
      if (sameName(header(data).name, name)) return data.subarray(HEADER);
    }
  }
  throw new Error(`no slot named ${name} in ${path}`);
}

// A slot header the pool cannot parse: a byte that is not zero after the name's
// terminator. The file's own bytes stay as they were.
async function damageSlotHeader(path: string, name: string) {
  const dir = await directory(`${path}/${SLOTS}`);
  if (dir) {
    for await (const [, handle] of walk(dir)) {
      if (sameName(header(await bytes(handle)).name, name)) {
        await overwrite(handle, new Uint8Array([1]), NAME - 1, false);
        return;
      }
    }
  }
  throw new Error(`no slot named ${name} in ${path}`);
}

// What a crash in the middle of a commit leaves: a rollback journal whose header
// is valid and that holds the page it would restore. SQLite replays a journal
// like this when it next opens the database, unless the open is immutable.
async function addHotJournal(path: string, database: string) {
  const dir = await directory(`${path}/${SLOTS}`);
  if (!dir) throw new Error(`no directory ${path}`);
  let free: FileSystemFileHandle | null = null;
  let stored = "";
  let pages = 0;
  let firstPage: Uint8Array | null = null;
  for await (const [, handle] of walk(dir)) {
    const data = await bytes(handle);
    const { name } = header(data);
    if (sameName(name, database)) {
      stored = name;
      firstPage = data.slice(HEADER, HEADER + PAGE);
      pages = (data.length - HEADER) / PAGE;
    } else if (!name && data.length >= HEADER && !free) {
      free = handle;
    }
  }
  if (!firstPage || !free) throw new Error(`no database ${database} or no free slot in ${path}`);
  const nonce = crypto.getRandomValues(new Uint32Array(1))[0];
  const journal = new Uint8Array(SECTOR + 4 + PAGE + 4);
  const view = new DataView(journal.buffer);
  journal.set([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
  view.setUint32(8, 1); // records
  view.setUint32(12, nonce); // checksum seed
  view.setUint32(16, pages); // database size before the transaction, in pages
  view.setUint32(20, SECTOR);
  view.setUint32(24, PAGE);
  view.setUint32(SECTOR, 1); // page number
  journal.set(firstPage, SECTOR + 4);
  let checksum = nonce;
  for (let index = PAGE - 200; index > 0; index -= 200) checksum = (checksum + firstPage[index]) >>> 0;
  view.setUint32(SECTOR + 4 + PAGE, checksum);
  const slotHeader = new Uint8Array(HEADER);
  slotHeader.set(new TextEncoder().encode(`${stored}-journal`));
  new DataView(slotHeader.buffer).setUint32(NAME, JOURNAL_FLAGS);
  const slot = new Uint8Array(HEADER + journal.length);
  slot.set(slotHeader);
  slot.set(journal, HEADER);
  await overwrite(free, slot);
}

const operations = {
  /** Every file under `path` with the SHA-256 of its bytes. */
  async snapshot(path: string) {
    const dir = await directory(path);
    const files: Record<string, string> = {};
    if (!dir) return files;
    for await (const [name, handle] of walk(dir)) {
      files[name] = hex(await crypto.subtle.digest("SHA-256", await bytes(handle)));
    }
    return files;
  },
  async exists(path: string) {
    return (await directory(path)) !== null || (await file(path)) !== null;
  },
  slots,
  async slotData(path: string, name: string, offset: number, length: number) {
    return Array.from((await slotData(path, name)).subarray(offset, offset + length));
  },
  /** Whether any file under `path` holds `text` as UTF-8, and how many files were read. */
  async contains(path: string, text: string) {
    const needle = new TextEncoder().encode(text);
    const dir = await directory(path);
    let files = 0;
    let found = false;
    if (dir) {
      for await (const [, handle] of walk(dir)) {
        files += 1;
        const data = await bytes(handle);
        outer: for (let start = 0; start + needle.length <= data.length; start++) {
          for (let index = 0; index < needle.length; index++) {
            if (data[start + index] !== needle[index]) continue outer;
          }
          found = true;
          break;
        }
      }
    }
    return { found, files };
  },
  async read(path: string) {
    const handle = await file(path);
    return handle ? new TextDecoder().decode(await bytes(handle)) : null;
  },
  async write(path: string, text: string) {
    await overwrite((await file(path, true))!, new TextEncoder().encode(text));
  },
  addHotJournal,
  damageSlotHeader,
};

type Operation = keyof typeof operations;

self.addEventListener("message", async (event: MessageEvent<{ id: number; op: Operation; args: unknown[] }>) => {
  const { id, op, args } = event.data;
  try {
    const run = operations[op] as (...args: unknown[]) => Promise<unknown>;
    self.postMessage({ id, ok: true, value: await run(...args) });
  } catch (error) {
    self.postMessage({ id, ok: false, error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) });
  }
});
