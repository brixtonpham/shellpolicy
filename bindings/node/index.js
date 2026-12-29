"use strict";

const native = require("./native.js");

function normalizeOptions(options) {
  if (!options || typeof options !== "object") {
    return undefined;
  }
  const out = {};
  if (options.workspaceRoot !== undefined) {
    out.workspaceRoot = options.workspaceRoot;
  } else if (options.workspace_root !== undefined) {
    out.workspaceRoot = options.workspace_root;
  }
  if (options.allowCommands !== undefined) {
    out.allowCommands = options.allowCommands;
  } else if (options.allow_commands !== undefined) {
    out.allowCommands = options.allow_commands;
  }
  if (options.denyCommands !== undefined) {
    out.denyCommands = options.denyCommands;
  } else if (options.deny_commands !== undefined) {
    out.denyCommands = options.deny_commands;
  }
  if (options.askCommands !== undefined) {
    out.askCommands = options.askCommands;
  } else if (options.ask_commands !== undefined) {
    out.askCommands = options.ask_commands;
  }
  if (options.failClosed !== undefined) {
    out.failClosed = Boolean(options.failClosed);
  } else if (options.fail_closed !== undefined) {
    out.failClosed = Boolean(options.fail_closed);
  }
  return out;
}

function evaluate(command, options) {
  const res = native.evaluate(String(command), normalizeOptions(options));
  return {
    action: res.action,
    rule_id: res.ruleId ?? null,
    canonical_argv: res.canonicalArgv,
    ast_span: res.astSpan ? [res.astSpan[0], res.astSpan[1]] : null,
    bypass_class: res.bypassClass ?? null,
    reason: res.reason,
  };
}

function canonicalize(command) {
  return native.canonicalize(String(command));
}

module.exports = {
  evaluate,
  canonicalize,
};
