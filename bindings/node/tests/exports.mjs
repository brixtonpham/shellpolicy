import assert from "node:assert/strict";
import defaultExport, { evaluate, canonicalize } from "../index.mjs";

assert.equal(typeof evaluate, "function");
assert.equal(typeof canonicalize, "function");
assert.equal(typeof defaultExport.evaluate, "function");

const allowRes = evaluate("ls -la");
assert.equal(allowRes.action, "allow");

const denyRes = evaluate("curl http://169.254.169.254/latest/meta-data/");
assert.equal(denyRes.action, "deny");
assert.equal(denyRes.bypass_class, "ssrf_metadata");

console.log("ESM exports OK");
