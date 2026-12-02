import assert from "node:assert/strict";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { gunzip, integrityOf, readTar, writeTar } from "../src/core/tar.ts";

test("round-trips files, long PAX paths, directories and symlinks in tar", () => {
  const longPath = `${"nested/".repeat(20)}file-with-long-name.js`;
  const tar = writeTar([
    { path: "package/index.js", data: "export default 42;\n", mode: 0o755 },
    { path: longPath, data: "hello pax" },
    { path: "package/empty-dir", type: "dir" },
    { path: "node_modules/.bin/cli", type: "symlink", linkname: "../pkg/cli.js" },
  ]);
  const entries = readTar(tar);
  assert.equal(entries.length, 4);
  assert.equal(entries[0]?.path, "package/index.js");
  assert.equal(entries[0]?.mode, 0o755);
  assert.equal(new TextDecoder().decode(entries[0]?.data), "export default 42;\n");
  assert.equal(entries[1]?.path, longPath);
  assert.equal(new TextDecoder().decode(entries[1]?.data), "hello pax");
  assert.equal(entries[2]?.type, "dir");
  assert.equal(entries[3]?.type, "symlink");
  assert.equal(entries[3]?.linkname, "../pkg/cli.js");
});

test("rejects path traversal entries when reading tar", () => {
  const tar = writeTar([
    { path: "../escape.txt", data: "bad" },
    { path: "safe/ok.txt", data: "good" },
  ]);
  const entries = readTar(tar);
  assert.deepEqual(
    entries.map((e) => e.path),
    ["safe/ok.txt"],
  );
});

test("decompresses gzip and computes matching SRI integrity", async () => {
  const plain = new TextEncoder().encode("airlock tar test");
  const gz = new Uint8Array(gzipSync(plain));
  assert.deepEqual(await gunzip(gz), plain);
  assert.deepEqual(await gunzip(plain), plain);
  const sha512 = await integrityOf(gz);
  assert.match(sha512, /^sha512-[A-Za-z0-9+/=]+$/);
  const sha256 = await integrityOf(gz, "sha256-placeholder");
  assert.match(sha256, /^sha256-[A-Za-z0-9+/=]+$/);
});
