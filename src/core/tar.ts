const enc = new TextEncoder();
const dec = new TextDecoder();

export interface TarEntry {
  path: string;
  data?: Uint8Array | string;
  mode?: number;
  type?: "file" | "dir" | "symlink";
  linkname?: string;
}

export interface ParsedTarEntry {
  path: string;
  mode: number;
  type: "file" | "dir" | "symlink";
  data: Uint8Array;
  linkname?: string;
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Decompress gzip bytes using Web Streams (Node 24+ and browsers). */
export async function gunzip(bytes: Uint8Array): Promise<Uint8Array> {
  if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes;
  const copy = new Uint8Array(bytes);
  const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(controller) {
      controller.enqueue(copy);
      controller.close();
    },
  }).pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

const SRI_ALGOS: Record<string, string> = {
  sha1: "SHA-1",
  sha256: "SHA-256",
  sha384: "SHA-384",
  sha512: "SHA-512",
};

/** Compute an npm SRI hash (`sha512-...`), matching the algorithm of `expected` if given. */
export async function integrityOf(bytes: Uint8Array, expected?: string): Promise<string> {
  const prefix = expected?.split("-", 1)[0] ?? "sha512";
  const algo = SRI_ALGOS[prefix] ?? "SHA-512";
  const name = prefix in SRI_ALGOS ? prefix : "sha512";
  const buf = new Uint8Array(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest(algo, buf));
  return `${name}-${btoa(String.fromCharCode(...digest))}`;
}

function readAscii(buf: Uint8Array, start: number, len: number): string {
  let end = start;
  const limit = start + len;
  while (end < limit && buf[end] !== 0) end++;
  return dec.decode(buf.subarray(start, end));
}

function readOctal(buf: Uint8Array, start: number, len: number): number {
  const first = buf[start] ?? 0;
  if ((first & 0x80) !== 0) {
    let val = first & 0x7f;
    for (let i = 1; i < len; i++) val = val * 256 + (buf[start + i] ?? 0);
    return val;
  }
  const str = readAscii(buf, start, len).trim();
  return str ? Number.parseInt(str, 8) : 0;
}

function parsePax(bytes: Uint8Array): Record<string, string> {
  const out: Record<string, string> = {};
  let off = 0;
  while (off < bytes.length) {
    let sp = off;
    while (sp < bytes.length && bytes[sp] !== 0x20) sp++;
    if (sp >= bytes.length) break;
    const len = Number.parseInt(dec.decode(bytes.subarray(off, sp)), 10);
    if (!Number.isFinite(len) || len <= 0 || off + len > bytes.length) break;
    const rec = dec.decode(bytes.subarray(sp + 1, off + len - 1));
    const eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    off += len;
  }
  return out;
}

function sanitizePath(raw: string): string | undefined {
  if (raw.includes("\0")) return undefined;
  const parts: string[] = [];
  for (const part of raw.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") return undefined;
    parts.push(part);
  }
  return parts.length ? parts.join("/") : undefined;
}

/** Read entries from a POSIX/USTAR/PAX/GNU tar buffer, rejecting path traversal entries. */
export function readTar(tar: Uint8Array): ParsedTarEntry[] {
  const entries: ParsedTarEntry[] = [];
  let off = 0;
  let globalPax: Record<string, string> = {};
  let nextPax: Record<string, string> = {};
  let gnuLongName: string | undefined;
  let gnuLongLink: string | undefined;

  while (off + 512 <= tar.length) {
    const hdr = tar.subarray(off, off + 512);
    let zero = true;
    for (let i = 0; i < 512; i++) {
      if (hdr[i] !== 0) {
        zero = false;
        break;
      }
    }
    if (zero) break;

    const typeflag = hdr[156] ?? 0;
    const mode = readOctal(hdr, 100, 8) & 0o7777;
    let size = readOctal(hdr, 124, 12);
    const pax = { ...globalPax, ...nextPax };
    if (pax.size !== undefined) {
      const parsed = Number.parseInt(pax.size, 10);
      if (Number.isFinite(parsed) && parsed >= 0) size = parsed;
    }
    const dataStart = off + 512;
    const dataEnd = Math.min(dataStart + size, tar.length);
    const data = tar.subarray(dataStart, dataEnd);
    const step = 512 + Math.ceil(size / 512) * 512;

    if (typeflag === 0x78) {
      nextPax = { ...nextPax, ...parsePax(data) };
      off += step;
      continue;
    }
    if (typeflag === 0x67) {
      globalPax = { ...globalPax, ...parsePax(data) };
      off += step;
      continue;
    }
    if (typeflag === 0x4c) {
      gnuLongName = dec.decode(data).replace(/\0.*$/, "");
      off += step;
      continue;
    }
    if (typeflag === 0x4b) {
      gnuLongLink = dec.decode(data).replace(/\0.*$/, "");
      off += step;
      continue;
    }

    const namePart = readAscii(hdr, 0, 100);
    const prefixPart = readAscii(hdr, 345, 155);
    const ustarPath = prefixPart ? `${prefixPart}/${namePart}` : namePart;
    const rawPath = pax.path ?? gnuLongName ?? ustarPath;
    const rawLink = pax.linkpath ?? gnuLongLink ?? readAscii(hdr, 157, 100);

    nextPax = {};
    gnuLongName = undefined;
    gnuLongLink = undefined;
    off += step;

    const path = sanitizePath(rawPath);
    if (!path) continue;
    if (typeflag === 0 || typeflag === 0x30) {
      entries.push({ path, mode: mode || 0o644, type: "file", data });
    } else if (typeflag === 0x35) {
      entries.push({ path, mode: mode || 0o755, type: "dir", data: new Uint8Array(0) });
    } else if (typeflag === 0x32 && rawLink) {
      entries.push({
        path,
        mode: mode || 0o777,
        type: "symlink",
        data: new Uint8Array(0),
        linkname: rawLink,
      });
    }
  }
  return entries;
}

function paxRecord(key: string, value: string): Uint8Array {
  const rest = enc.encode(` ${key}=${value}\n`);
  let len = rest.length + 1;
  while (String(len).length + rest.length !== len) len = String(len).length + rest.length;
  return concatBytes([enc.encode(String(len)), rest]);
}

function needsPax(value: string): boolean {
  const bytes = enc.encode(value);
  if (bytes.length > 100) return true;
  for (const b of bytes) if (b > 127) return true;
  return false;
}

function makeHeader(
  name: string,
  size: number,
  mode: number,
  typeflag: number,
  linkname = "",
): Uint8Array {
  const hdr = new Uint8Array(512);
  hdr.set(enc.encode(name).subarray(0, 100), 0);
  hdr.set(enc.encode(`${mode.toString(8).padStart(7, "0")}\0`), 100);
  hdr.set(enc.encode("0000000\0"), 108);
  hdr.set(enc.encode("0000000\0"), 116);
  hdr.set(enc.encode(`${size.toString(8).padStart(11, "0")}\0`), 124);
  hdr.set(enc.encode("00000000000\0"), 136);
  hdr.fill(0x20, 148, 156);
  hdr[156] = typeflag;
  if (linkname) hdr.set(enc.encode(linkname).subarray(0, 100), 157);
  hdr.set(enc.encode("ustar\0"), 257);
  hdr.set(enc.encode("00"), 263);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i] ?? 0;
  hdr.set(enc.encode(`${sum.toString(8).padStart(6, "0")}\0 `), 148);
  return hdr;
}

function pad512(data: Uint8Array): Uint8Array {
  const rem = data.length % 512;
  if (rem === 0) return data;
  const out = new Uint8Array(data.length + (512 - rem));
  out.set(data);
  return out;
}

/** Write entries into a POSIX/USTAR tar buffer, emitting PAX headers for long or non-ASCII paths. */
export function writeTar(entries: Iterable<TarEntry>): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const entry of entries) {
    const type = entry.type ?? "file";
    const data =
      type === "file"
        ? typeof entry.data === "string"
          ? enc.encode(entry.data)
          : (entry.data ?? new Uint8Array(0))
        : new Uint8Array(0);
    const linkname = type === "symlink" ? (entry.linkname ?? "") : "";
    const mode = entry.mode ?? (type === "dir" ? 0o755 : type === "symlink" ? 0o777 : 0o644);
    const typeflag = type === "dir" ? 0x35 : type === "symlink" ? 0x32 : 0x30;

    const paxParts: Uint8Array[] = [];
    if (needsPax(entry.path)) paxParts.push(paxRecord("path", entry.path));
    if (linkname && needsPax(linkname)) paxParts.push(paxRecord("linkpath", linkname));
    if (paxParts.length) {
      const paxData = concatBytes(paxParts);
      parts.push(makeHeader("PaxHeader", paxData.length, 0o644, 0x78));
      parts.push(pad512(paxData));
    }

    parts.push(makeHeader(entry.path, data.length, mode, typeflag, linkname));
    if (data.length) parts.push(pad512(data));
  }
  parts.push(new Uint8Array(1024));
  return concatBytes(parts);
}
