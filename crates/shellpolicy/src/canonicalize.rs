use crate::ast::{CommandNode, ParseError, Program, SimpleCommand, Statement, Word, WordPart};
use crate::lexer::parse_program;

/// Collapse a parsed [`Word`] into its canonical string representation.
///
/// Quote-splitting (`r""m`, `""rm""`), backslash escapes (`r\m`), and ANSI-C
/// hex/octal escapes (`$'\x72\x6d'`) are all normalized to plain text.
pub fn word_to_string(word: &Word) -> String {
    let mut out = String::new();
    for part in &word.parts {
        match part {
            WordPart::Unquoted(s) | WordPart::SingleQuoted(s) | WordPart::DoubleQuoted(s) => {
                out.push_str(s);
            }
            WordPart::AnsiCQuoted { decoded, .. } => out.push_str(decoded),
            WordPart::BackslashEscaped(ch) => out.push(*ch),
            WordPart::IfsExpansion(_) => out.push(' '),
            WordPart::CommandSubstitution { raw, .. } => {
                out.push_str("$(");
                out.push_str(raw);
                out.push(')');
            }
            WordPart::ProcessSubstitution { direction, raw, .. } => {
                out.push(*direction);
                out.push('(');
                out.push_str(raw);
                out.push(')');
            }
        }
    }
    out
}

/// Canonicalize a single [`SimpleCommand`] into its effective `argv` vector.
///
/// Words containing `$IFS` or `${IFS}` expansions are split into separate
/// arguments just as POSIX shells do during word splitting.
pub fn canonicalize_simple_command(cmd: &SimpleCommand) -> Vec<String> {
    let mut argv = Vec::new();
    for word in &cmd.words {
        if word.has_ifs_expansion() {
            let mut current = String::new();
            for part in &word.parts {
                match part {
                    WordPart::IfsExpansion(_) => {
                        if !current.is_empty() {
                            argv.push(std::mem::take(&mut current));
                        }
                    }
                    WordPart::Unquoted(s)
                    | WordPart::SingleQuoted(s)
                    | WordPart::DoubleQuoted(s) => current.push_str(s),
                    WordPart::AnsiCQuoted { decoded, .. } => current.push_str(decoded),
                    WordPart::BackslashEscaped(ch) => current.push(*ch),
                    WordPart::CommandSubstitution { raw, .. } => {
                        current.push_str("$(");
                        current.push_str(raw);
                        current.push(')');
                    }
                    WordPart::ProcessSubstitution { direction, raw, .. } => {
                        current.push(*direction);
                        current.push('(');
                        current.push_str(raw);
                        current.push(')');
                    }
                }
            }
            if !current.is_empty() {
                argv.push(current);
            }
        } else {
            argv.push(word_to_string(word));
        }
    }
    argv
}

/// Collect canonical `argv` lists for every simple command in a [`Program`].
pub fn canonicalize_program(program: &Program) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    collect_statements(&program.statements, &mut out);
    out
}

fn collect_statements(statements: &[Statement], out: &mut Vec<Vec<String>>) {
    for stmt in statements {
        for node in &stmt.pipeline.commands {
            match node {
                CommandNode::Simple(cmd) => {
                    let argv = canonicalize_simple_command(cmd);
                    if !argv.is_empty() {
                        out.push(argv);
                    }
                }
                CommandNode::Subshell { statements, .. } => {
                    collect_statements(statements, out);
                }
            }
        }
    }
}

/// Parse and canonicalize all commands in a shell command string.
pub fn canonicalize(command: &str) -> Result<Vec<Vec<String>>, ParseError> {
    let program = parse_program(command)?;
    Ok(canonicalize_program(&program))
}

/// Extract the command basename from `argv[0]` (e.g. `/bin/rm` -> `rm`).
pub fn command_basename(arg0: &str) -> &str {
    arg0.rsplit('/').next().unwrap_or(arg0)
}
