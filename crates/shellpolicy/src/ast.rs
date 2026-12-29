use serde::{Deserialize, Serialize};

/// Byte-offset span `(start, end)` in the original input command string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub const fn as_tuple(self) -> (usize, usize) {
        (self.start, self.end)
    }
}

/// A single component inside a shell word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WordPart {
    /// Unquoted literal text.
    Unquoted(String),
    /// Single-quoted literal text (`'...'`).
    SingleQuoted(String),
    /// Double-quoted literal text (`"..."`) after quote-escape decoding.
    DoubleQuoted(String),
    /// ANSI-C quoted text (`$'...'`) after escape decoding.
    AnsiCQuoted { raw: String, decoded: String },
    /// Backslash-escaped single character outside quotes (`\x`).
    BackslashEscaped(char),
    /// `$IFS` or `${IFS...}` expansion.
    IfsExpansion(String),
    /// Command substitution `$(...)` or `` `...` ``.
    CommandSubstitution { raw: String, span: Span },
    /// Process substitution `<(...)` or `>(...)`.
    ProcessSubstitution {
        direction: char,
        raw: String,
        span: Span,
    },
}

/// A parsed shell word composed of one or more concatenated parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub parts: Vec<WordPart>,
    pub span: Span,
}

impl Word {
    /// Returns true if this word contains any `$IFS` / `${IFS}` expansion.
    pub fn has_ifs_expansion(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::IfsExpansion(_)))
    }

    /// Returns true if this word contains command or process substitution.
    pub fn first_substitution_span(&self) -> Option<(Span, &'static str)> {
        for p in &self.parts {
            match p {
                WordPart::CommandSubstitution { span, .. } => {
                    return Some((*span, "command_substitution"));
                }
                WordPart::ProcessSubstitution { span, .. } => {
                    return Some((*span, "process_substitution"));
                }
                _ => {}
            }
        }
        None
    }

    /// Returns true if this word uses obfuscated quote splitting, backslash
    /// splitting, or ANSI-C hex/octal/unicode escapes.
    pub fn is_quote_split_obfuscated(&self) -> bool {
        for part in &self.parts {
            if let WordPart::AnsiCQuoted { raw, .. } = part {
                if raw.contains("\\x")
                    || raw.contains("\\u")
                    || raw.contains("\\U")
                    || has_octal_escape(raw)
                {
                    return true;
                }
            }
            if let WordPart::BackslashEscaped(ch) = part {
                if ch.is_ascii_alphanumeric() {
                    return true;
                }
            }
        }

        if self.parts.len() <= 1 {
            return false;
        }

        // Empty quotes concatenated with other parts (e.g., r""m, ""rm"", ''rm)
        let has_empty_quote = self.parts.iter().any(|p| match p {
            WordPart::SingleQuoted(s) | WordPart::DoubleQuoted(s) => s.is_empty(),
            _ => false,
        });
        if has_empty_quote {
            return true;
        }

        // Mixing quoted and unquoted parts inside a single word (e.g., 'r'm, "r"m)
        // Allow normal flag=value forms like --format="json" or KEY="val".
        let first_is_flag_or_assign = match self.parts.first() {
            Some(WordPart::Unquoted(s)) => s.ends_with('='),
            _ => false,
        };
        if first_is_flag_or_assign && self.parts.len() == 2 {
            return false;
        }

        let has_quoted = self.parts.iter().any(|p| {
            matches!(
                p,
                WordPart::SingleQuoted(_)
                    | WordPart::DoubleQuoted(_)
                    | WordPart::AnsiCQuoted { .. }
            )
        });
        let has_unquoted = self
            .parts
            .iter()
            .any(|p| matches!(p, WordPart::Unquoted(_) | WordPart::BackslashEscaped(_)));

        has_quoted && has_unquoted
    }
}

fn has_octal_escape(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes[i + 1].is_ascii_digit() && bytes[i + 1] <= b'7' {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

/// Environment variable assignment preceding a command (`FOO=bar`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAssignment {
    pub name: String,
    pub value: Word,
    pub span: Span,
}

/// Redirection operator kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedirectionKind {
    Output,     // >
    Append,     // >>
    Clobber,    // >|
    Input,      // <
    ReadWrite,  // <>
    HereDoc,    // << or <<-
    HereString, // <<<
    OutputBoth, // &> or &>>
    DupOutput,  // >&
    DupInput,   // <&
}

impl RedirectionKind {
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::Output | Self::Append | Self::Clobber | Self::ReadWrite | Self::OutputBoth
        )
    }

    pub const fn is_heredoc(self) -> bool {
        matches!(self, Self::HereDoc | Self::HereString)
    }
}

/// A parsed redirection attached to a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirection {
    pub fd: Option<u32>,
    pub kind: RedirectionKind,
    pub target: Word,
    pub span: Span,
}

/// A single simple command or subshell node inside a pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandNode {
    Simple(SimpleCommand),
    Subshell {
        statements: Vec<Statement>,
        redirections: Vec<Redirection>,
        span: Span,
    },
}

/// A simple command with optional env assignments, words, and redirections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleCommand {
    pub env_assignments: Vec<EnvAssignment>,
    pub words: Vec<Word>,
    pub redirections: Vec<Redirection>,
    pub span: Span,
}

/// A pipeline of one or more commands joined by `|` or `|&`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub negated: bool,
    pub commands: Vec<CommandNode>,
    pub span: Span,
}

/// Logical/list separator between pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListOp {
    And,        // &&
    Or,         // ||
    Seq,        // ; or \n
    Background, // &
}

/// A pipeline plus its optional trailing list operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub pipeline: Pipeline,
    pub next_op: Option<ListOp>,
}

/// Top-level parsed shell program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub statements: Vec<Statement>,
}

/// Error produced when parsing malformed or unclosed shell syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseError {
    pub message: String,
    pub span: Span,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {}..{}",
            self.message, self.span.start, self.span.end
        )
    }
}

impl std::error::Error for ParseError {}
