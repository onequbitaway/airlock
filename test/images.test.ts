import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pruneImages } from "../src/node.ts";

test("pruneImages removes leftovers of stopped builds and images that no scan used", () => {
  const dir = mkdtempSync(join(tmpdir(), "airlock-images-"));
  const old = new Date(Date.now() - 40 * 86_400_000);
  const hourAgo = new Date(Date.now() - 2 * 3_600_000);
  const file = (name: string, time?: Date) => {
    writeFileSync(join(dir, name), "");
    if (time) utimesSync(join(dir, name), time, time);
  };
  file("alpine-aaaa.img", old); // the image of this scan: kept, also when old
  file("alpine-bbbb.img"); // another ecosystem, used recently
  file("alpine-cccc.img", old); // not used for 40 days
  file("alpine-cccc.img.failed", old);
  file("alpine-dddd.img.failed"); // a recent failure: kept for the retry delay
  file(`alpine-aaaa.img.${process.pid}.1.tmp`); // a build that runs now
  file("alpine-aaaa.img.999999999.1.tmp"); // a build of a stopped process
  file(`alpine-aaaa.img.${process.pid}.2.tmp`, hourAgo); // too old to be a running build
  file("notes.txt", old);
  pruneImages(dir, join(dir, "alpine-aaaa.img"));
  assert.deepEqual(
    readdirSync(dir).sort(),
    [
      `alpine-aaaa.img.${process.pid}.1.tmp`,
      "alpine-aaaa.img",
      "alpine-bbbb.img",
      "alpine-dddd.img.failed",
      "notes.txt",
    ].sort(),
  );
});
