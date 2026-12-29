export interface PolicyOptions {
  workspaceRoot?: string;
  workspace_root?: string;
  allowCommands?: string[];
  allow_commands?: string[];
  denyCommands?: string[];
  deny_commands?: string[];
  askCommands?: string[];
  ask_commands?: string[];
  failClosed?: boolean;
  fail_closed?: boolean;
}

export interface Decision {
  action: "allow" | "ask" | "deny";
  rule_id: string | null;
  canonical_argv: string[];
  ast_span: [number, number] | null;
  bypass_class: string | null;
  reason: string;
}

export function evaluate(command: string, options?: PolicyOptions): Decision;
export function canonicalize(command: string): string[][];
