import assert from "node:assert/strict";
import { test } from "node:test";
import { nameOf, satisfies, shQuote } from "../src/core/scan.ts";

test("finds the name in a spec", () => {
  assert.equal(nameOf("is-number@7.0.0"), "is-number");
  assert.equal(nameOf("@types/ms@2.1.0"), "@types/ms");
  assert.equal(nameOf("@types/ms"), "@types/ms");
  assert.equal(nameOf("left-pad"), "left-pad");
  assert.equal(nameOf("/root/x.tgz"), undefined);
});

test("quotes for the shell", () => {
  assert.equal(shQuote("it's"), `'it'\\''s'`);
});

test("matches npm semver ranges", () => {
  assert.equal(satisfies("1.2.3", "^1.0.0"), true);
  assert.equal(satisfies("2.0.0", "^1.0.0"), false);
  assert.equal(satisfies("0.2.5", "^0.2.3"), true);
  assert.equal(satisfies("0.3.0", "^0.2.3"), false);
  assert.equal(satisfies("1.2.9", "~1.2.3"), true);
  assert.equal(satisfies("1.3.0", "~1.2.3"), false);
  assert.equal(satisfies("1.5.0", ">=1.2.0 <2.0.0"), true);
  assert.equal(satisfies("2.0.0", ">=1.2.0 <2.0.0"), false);
  assert.equal(satisfies("2.1.0", "1.x || >=2.0.0"), true);
  assert.equal(satisfies("1.4.0", "1.0.0 - 1.5.0"), true);
  assert.equal(satisfies("2.0.0-alpha.1", "^1.0.0 || ^2.0.0"), false);
  assert.equal(satisfies("2.0.0-alpha.2", ">=2.0.0-alpha.1"), true);
});
