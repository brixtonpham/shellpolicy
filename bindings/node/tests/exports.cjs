"use strict";

const assert = require("node:assert/strict");
const mod = require("../index.js");

assert.equal(typeof mod.evaluate, "function");
assert.equal(typeof mod.canonicalize, "function");

const allowRes = mod.evaluate("git status");
assert.equal(allowRes.action, "allow");

const denyRes = mod.evaluate('r""m -rf /');
assert.equal(denyRes.action, "deny");
assert.equal(denyRes.bypass_class, "quote_splitting");
assert.deepEqual(denyRes.canonical_argv, ["rm", "-rf", "/"]);

console.log("CJS exports OK");
