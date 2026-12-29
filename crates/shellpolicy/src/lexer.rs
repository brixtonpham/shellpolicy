use crate::ast::{
    CommandNode, EnvAssignment, ListOp, ParseError, Pipeline, Program, Redirection,
    RedirectionKind, SimpleCommand, Span, Statement, Word, WordPart,
};

/// Parse a POSIX/Bash command string into a [`Program`] AST.
///
/// Returns `Err(ParseError)` on malformed syntax, unclosed quotes,
/// unbalanced substitutions/subshells, or embedded NUL bytes.
pub fn parse_program(input: &str) -> Result<Program, ParseError> {
    if let Some(idx) = input.find('\0') {
        return Err(ParseError {
            message: "embedded NUL byte in shell command".to_string(),
            span: Span::new(idx, idx + 1),
        });
    }
    let mut parser = Parser::new(input);
    let statements = parser.parse_statements(false)?;
    Ok(Program { statements })
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    pending_heredocs: Vec<(String, bool)>, // (delimiter, strip_tabs)
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            pending_heredocs: Vec::new(),
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn skip_hspaces(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' || b == b'\r' {
                self.pos += 1;
            } else if b == b'\\' && self.peek_at(1) == Some(b'\n') {
                // Line continuation
                self.pos += 2;
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some(b'#') {
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
        }
    }

    fn consume_pending_heredocs(&mut self) {
        if self.pending_heredocs.is_empty() {
            return;
        }
        let heredocs = std::mem::take(&mut self.pending_heredocs);
        for (delim, strip_tabs) in heredocs {
            while !self.is_eof() {
                let line_start = self.pos;
                while !self.is_eof() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                let line_end = self.pos;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                let mut line = &self.src[line_start..line_end];
                if line.ends_with('\r') {
                    line = &line[..line.len() - 1];
                }
                if strip_tabs {
                    line = line.trim_start_matches('\t');
                }
                if line == delim {
                    break;
                }
            }
        }
    }

    fn parse_statements(&mut self, stop_at_rparen: bool) -> Result<Vec<Statement>, ParseError> {
        let mut statements = Vec::new();
        loop {
            self.skip_hspaces();
            self.skip_comment();
            while self.peek() == Some(b'\n') {
                self.pos += 1;
                self.consume_pending_heredocs();
                self.skip_hspaces();
                self.skip_comment();
            }
            if self.is_eof() {
                break;
            }
            if stop_at_rparen && self.peek() == Some(b')') {
                break;
            }
            if self.peek() == Some(b';') {
                let start = self.pos;
                if self.peek_at(1) == Some(b';') {
                    return Err(ParseError {
                        message: "unexpected token ';;'".to_string(),
                        span: Span::new(start, start + 2),
                    });
                }
                self.pos += 1;
                continue;
            }

            let pipeline = self.parse_pipeline(stop_at_rparen)?;
            self.skip_hspaces();
            self.skip_comment();

            let next_op = match self.peek() {
                Some(b'&') if self.peek_at(1) == Some(b'&') => {
                    self.pos += 2;
                    Some(ListOp::And)
                }
                Some(b'|') if self.peek_at(1) == Some(b'|') => {
                    self.pos += 2;
                    Some(ListOp::Or)
                }
                Some(b';') => {
                    self.pos += 1;
                    Some(ListOp::Seq)
                }
                Some(b'&') => {
                    self.pos += 1;
                    Some(ListOp::Background)
                }
                Some(b'\n') => {
                    self.pos += 1;
                    self.consume_pending_heredocs();
                    Some(ListOp::Seq)
                }
                Some(b')') if stop_at_rparen => None,
                None => None,
                Some(_) => {
                    let s = self.pos;
                    return Err(ParseError {
                        message: "unexpected token after pipeline".to_string(),
                        span: Span::new(s, (s + 1).min(self.bytes.len())),
                    });
                }
            };

            statements.push(Statement { pipeline, next_op });

            if matches!(next_op, Some(ListOp::And | ListOp::Or)) {
                // Must be followed by another pipeline (allowing newlines after && / ||)
                self.skip_hspaces();
                while self.peek() == Some(b'\n') {
                    self.pos += 1;
                    self.consume_pending_heredocs();
                    self.skip_hspaces();
                }
                if self.is_eof() || (stop_at_rparen && self.peek() == Some(b')')) {
                    return Err(ParseError {
                        message: "trailing logical operator without following command".to_string(),
                        span: Span::new(self.pos.saturating_sub(2), self.pos),
                    });
                }
            }
        }
        Ok(statements)
    }

    fn parse_pipeline(&mut self, stop_at_rparen: bool) -> Result<Pipeline, ParseError> {
        self.skip_hspaces();
        let start = self.pos;
        let mut negated = false;

        if self.peek() == Some(b'!') {
            let next = self.peek_at(1);
            if matches!(next, Some(b' ' | b'\t' | b'\n' | b'(')) {
                negated = true;
                self.pos += 1;
                self.skip_hspaces();
            }
        }

        let mut commands = Vec::new();
        let first = self.parse_command_node(stop_at_rparen)?;
        commands.push(first);

        loop {
            self.skip_hspaces();
            if self.peek() == Some(b'|') && self.peek_at(1) != Some(b'|') {
                let pipe_pos = self.pos;
                self.pos += 1;
                if self.peek() == Some(b'&') {
                    self.pos += 1;
                }
                self.skip_hspaces();
                while self.peek() == Some(b'\n') {
                    self.pos += 1;
                    self.consume_pending_heredocs();
                    self.skip_hspaces();
                }
                if self.is_eof()
                    || self.peek() == Some(b'|')
                    || (stop_at_rparen && self.peek() == Some(b')'))
                {
                    return Err(ParseError {
                        message: "expected command after pipe operator".to_string(),
                        span: Span::new(pipe_pos, (pipe_pos + 1).min(self.bytes.len())),
                    });
                }
                let next_cmd = self.parse_command_node(stop_at_rparen)?;
                commands.push(next_cmd);
            } else {
                break;
            }
        }

        let end = self.pos;
        Ok(Pipeline {
            negated,
            commands,
            span: Span::new(start, end),
        })
    }

    fn parse_command_node(&mut self, stop_at_rparen: bool) -> Result<CommandNode, ParseError> {
        self.skip_hspaces();
        if self.peek() == Some(b'(') {
            self.parse_subshell()
        } else {
            let cmd = self.parse_simple_command(stop_at_rparen)?;
            Ok(CommandNode::Simple(cmd))
        }
    }

    fn parse_subshell(&mut self) -> Result<CommandNode, ParseError> {
        let start = self.pos;
        self.pos += 1; // consume '('
        let statements = self.parse_statements(true)?;
        if self.peek() != Some(b')') {
            return Err(ParseError {
                message: "unclosed subshell '('".to_string(),
                span: Span::new(start, self.pos),
            });
        }
        self.pos += 1; // consume ')'
        if statements.is_empty() {
            return Err(ParseError {
                message: "empty subshell '()'".to_string(),
                span: Span::new(start, self.pos),
            });
        }
        let mut redirections = Vec::new();
        loop {
            self.skip_hspaces();
            if let Some(redir) = self.try_parse_redirection()? {
                redirections.push(redir);
            } else {
                break;
            }
        }
        let end = self.pos;
        Ok(CommandNode::Subshell {
            statements,
            redirections,
            span: Span::new(start, end),
        })
    }

    fn parse_simple_command(&mut self, stop_at_rparen: bool) -> Result<SimpleCommand, ParseError> {
        self.skip_hspaces();
        let start = self.pos;
        let mut env_assignments = Vec::new();
        let mut words = Vec::new();
        let mut redirections = Vec::new();

        loop {
            self.skip_hspaces();
            if self.is_eof() {
                break;
            }
            match self.peek() {
                Some(b'|' | b'&' | b';' | b'\n' | b'#') => break,
                Some(b')') if stop_at_rparen => break,
                Some(b')') => {
                    return Err(ParseError {
                        message: "unexpected closing ')'".to_string(),
                        span: Span::new(self.pos, self.pos + 1),
                    });
                }
                _ => {}
            }

            if let Some(redir) = self.try_parse_redirection()? {
                redirections.push(redir);
                continue;
            }

            let word = self.parse_word()?;
            if words.is_empty() {
                if let Some(assign) = try_split_env_assignment(&word) {
                    env_assignments.push(assign);
                    continue;
                }
            }
            words.push(word);
        }

        let end = self.pos;
        if env_assignments.is_empty() && words.is_empty() && redirections.is_empty() {
            return Err(ParseError {
                message: "expected command".to_string(),
                span: Span::new(start, (start + 1).min(self.bytes.len())),
            });
        }

        Ok(SimpleCommand {
            env_assignments,
            words,
            redirections,
            span: Span::new(start, end),
        })
    }

    fn try_parse_redirection(&mut self) -> Result<Option<Redirection>, ParseError> {
        let saved = self.pos;

        // Optional leading file descriptor digits (e.g. 2>, 2>&1)
        let mut fd: Option<u32> = None;
        let mut digit_end = self.pos;
        while digit_end < self.bytes.len() && self.bytes[digit_end].is_ascii_digit() {
            digit_end += 1;
        }
        if digit_end > self.pos
            && matches!(self.bytes.get(digit_end), Some(b'>' | b'<'))
            && !(self.bytes.get(digit_end) == Some(&b'<')
                && self.bytes.get(digit_end + 1) == Some(&b'('))
            && !(self.bytes.get(digit_end) == Some(&b'>')
                && self.bytes.get(digit_end + 1) == Some(&b'('))
        {
            if let Ok(parsed_fd) = self.src[self.pos..digit_end].parse::<u32>() {
                fd = Some(parsed_fd);
                self.pos = digit_end;
            }
        }

        // Do not confuse process substitution `<(` or `>(` with redirection.
        if matches!(self.peek(), Some(b'<' | b'>')) && self.peek_at(1) == Some(b'(') {
            self.pos = saved;
            return Ok(None);
        }

        // `&>` and `&>>` (only if no explicit fd)
        let (kind, strip_tabs) =
            if fd.is_none() && self.peek() == Some(b'&') && self.peek_at(1) == Some(b'>') {
                self.pos += 2;
                if self.peek() == Some(b'>') {
                    self.pos += 1;
                }
                (RedirectionKind::OutputBoth, false)
            } else if self.peek() == Some(b'>') {
                self.pos += 1;
                match self.peek() {
                    Some(b'>') => {
                        self.pos += 1;
                        (RedirectionKind::Append, false)
                    }
                    Some(b'|') => {
                        self.pos += 1;
                        (RedirectionKind::Clobber, false)
                    }
                    Some(b'&') => {
                        self.pos += 1;
                        (RedirectionKind::DupOutput, false)
                    }
                    _ => (RedirectionKind::Output, false),
                }
            } else if self.peek() == Some(b'<') {
                self.pos += 1;
                match self.peek() {
                    Some(b'<') => {
                        self.pos += 1;
                        if self.peek() == Some(b'<') {
                            self.pos += 1;
                            (RedirectionKind::HereString, false)
                        } else if self.peek() == Some(b'-') {
                            self.pos += 1;
                            (RedirectionKind::HereDoc, true)
                        } else {
                            (RedirectionKind::HereDoc, false)
                        }
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        (RedirectionKind::ReadWrite, false)
                    }
                    Some(b'&') => {
                        self.pos += 1;
                        (RedirectionKind::DupInput, false)
                    }
                    _ => (RedirectionKind::Input, false),
                }
            } else {
                self.pos = saved;
                return Ok(None);
            };

        self.skip_hspaces();
        if self.is_eof() || matches!(self.peek(), Some(b'|' | b'&' | b';' | b'\n' | b')')) {
            return Err(ParseError {
                message: "missing redirection target".to_string(),
                span: Span::new(saved, self.pos),
            });
        }

        let target = self.parse_word()?;
        if kind == RedirectionKind::HereDoc {
            let delim = crate::canonicalize::word_to_string(&target);
            self.pending_heredocs.push((delim, strip_tabs));
        }

        Ok(Some(Redirection {
            fd,
            kind,
            target,
            span: Span::new(saved, self.pos),
        }))
    }

    fn parse_word(&mut self) -> Result<Word, ParseError> {
        let start = self.pos;
        let mut parts = Vec::new();
        let mut current_unquoted = String::new();

        let flush_unquoted = |buf: &mut String, parts: &mut Vec<WordPart>| {
            if !buf.is_empty() {
                parts.push(WordPart::Unquoted(std::mem::take(buf)));
            }
        };

        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' | b'|' | b';' | b'&' | b')' => break,
                b'<' | b'>' => {
                    if self.peek_at(1) == Some(b'(') {
                        flush_unquoted(&mut current_unquoted, &mut parts);
                        let part = self.parse_process_substitution()?;
                        parts.push(part);
                    } else {
                        break;
                    }
                }
                b'(' => {
                    // Unquoted '(' outside process/command substitution is invalid in simple words
                    // unless part of a glob/extglob; fail closed if unmatched.
                    return Err(ParseError {
                        message: "unexpected '(' in word".to_string(),
                        span: Span::new(self.pos, self.pos + 1),
                    });
                }
                b'\'' => {
                    flush_unquoted(&mut current_unquoted, &mut parts);
                    let s = self.parse_single_quoted()?;
                    parts.push(WordPart::SingleQuoted(s));
                }
                b'"' => {
                    flush_unquoted(&mut current_unquoted, &mut parts);
                    self.parse_double_quoted(&mut parts)?;
                }
                b'\\' => {
                    flush_unquoted(&mut current_unquoted, &mut parts);
                    let esc_start = self.pos;
                    self.pos += 1;
                    if self.is_eof() {
                        return Err(ParseError {
                            message: "trailing backslash at end of input".to_string(),
                            span: Span::new(esc_start, self.pos),
                        });
                    }
                    let ch = self.next_char();
                    if ch != '\n' {
                        parts.push(WordPart::BackslashEscaped(ch));
                    }
                }
                b'`' => {
                    flush_unquoted(&mut current_unquoted, &mut parts);
                    let part = self.parse_backtick()?;
                    parts.push(part);
                }
                b'$' => {
                    if self.peek_at(1) == Some(b'\'') {
                        flush_unquoted(&mut current_unquoted, &mut parts);
                        let part = self.parse_ansi_c_quoted()?;
                        parts.push(part);
                    } else if self.peek_at(1) == Some(b'(') {
                        flush_unquoted(&mut current_unquoted, &mut parts);
                        let part = self.parse_dollar_paren()?;
                        parts.push(part);
                    } else if let Some(ifs_raw) = self.try_parse_ifs_expansion() {
                        flush_unquoted(&mut current_unquoted, &mut parts);
                        parts.push(WordPart::IfsExpansion(ifs_raw));
                    } else if self.peek_at(1) == Some(b'{') {
                        // Validate balanced `${...}`
                        let brace_start = self.pos;
                        let raw = self.parse_braced_param()?;
                        if is_ifs_braced_expr(&raw) {
                            flush_unquoted(&mut current_unquoted, &mut parts);
                            parts.push(WordPart::IfsExpansion(raw));
                        } else {
                            let _ = brace_start;
                            current_unquoted.push_str(&raw);
                        }
                    } else {
                        current_unquoted.push('$');
                        self.pos += 1;
                    }
                }
                _ => {
                    let ch = self.next_char();
                    current_unquoted.push(ch);
                }
            }
        }

        flush_unquoted(&mut current_unquoted, &mut parts);

        if parts.is_empty() {
            return Err(ParseError {
                message: "expected word".to_string(),
                span: Span::new(start, (start + 1).min(self.bytes.len())),
            });
        }

        Ok(Word {
            parts,
            span: Span::new(start, self.pos),
        })
    }

    fn next_char(&mut self) -> char {
        let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
        self.pos += ch.len_utf8();
        ch
    }

    fn parse_single_quoted(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        self.pos += 1; // opening '
        let content_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = self.src[content_start..self.pos].to_string();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += 1;
        }
        Err(ParseError {
            message: "unclosed single quote".to_string(),
            span: Span::new(start, self.pos),
        })
    }

    fn parse_double_quoted(&mut self, parts: &mut Vec<WordPart>) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 1; // opening "
        let mut buf = String::new();
        let mut emitted_any = false;

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    if !buf.is_empty() || !emitted_any {
                        parts.push(WordPart::DoubleQuoted(buf));
                    }
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    if self.is_eof() {
                        return Err(ParseError {
                            message: "unclosed double quote after backslash".to_string(),
                            span: Span::new(start, self.pos),
                        });
                    }
                    let ch = self.next_char();
                    match ch {
                        '"' | '\\' | '$' | '`' => buf.push(ch),
                        '\n' => {} // line continuation
                        other => {
                            buf.push('\\');
                            buf.push(other);
                        }
                    }
                }
                b'`' => {
                    if !buf.is_empty() {
                        parts.push(WordPart::DoubleQuoted(std::mem::take(&mut buf)));
                    }
                    parts.push(self.parse_backtick()?);
                    emitted_any = true;
                }
                b'$' if self.peek_at(1) == Some(b'(') => {
                    if !buf.is_empty() {
                        parts.push(WordPart::DoubleQuoted(std::mem::take(&mut buf)));
                    }
                    parts.push(self.parse_dollar_paren()?);
                    emitted_any = true;
                }
                b'$' => {
                    if let Some(ifs_raw) = self.try_parse_ifs_expansion() {
                        if !buf.is_empty() {
                            parts.push(WordPart::DoubleQuoted(std::mem::take(&mut buf)));
                        }
                        parts.push(WordPart::IfsExpansion(ifs_raw));
                        emitted_any = true;
                    } else if self.peek_at(1) == Some(b'{') {
                        let raw = self.parse_braced_param()?;
                        if is_ifs_braced_expr(&raw) {
                            if !buf.is_empty() {
                                parts.push(WordPart::DoubleQuoted(std::mem::take(&mut buf)));
                            }
                            parts.push(WordPart::IfsExpansion(raw));
                            emitted_any = true;
                        } else {
                            buf.push_str(&raw);
                        }
                    } else {
                        buf.push('$');
                        self.pos += 1;
                    }
                }
                _ => {
                    let ch = self.next_char();
                    buf.push(ch);
                }
            }
        }

        Err(ParseError {
            message: "unclosed double quote".to_string(),
            span: Span::new(start, self.pos),
        })
    }

    fn parse_ansi_c_quoted(&mut self) -> Result<WordPart, ParseError> {
        let start = self.pos;
        self.pos += 2; // consume $'
        let raw_start = self.pos;
        let mut decoded = String::new();

        while let Some(b) = self.peek() {
            if b == b'\'' {
                let raw = self.src[raw_start..self.pos].to_string();
                self.pos += 1;
                return Ok(WordPart::AnsiCQuoted { raw, decoded });
            }
            if b == b'\\' {
                self.pos += 1;
                if self.is_eof() {
                    return Err(ParseError {
                        message: "unclosed ANSI-C quote".to_string(),
                        span: Span::new(start, self.pos),
                    });
                }
                let esc = self.next_char();
                match esc {
                    'a' => decoded.push('\x07'),
                    'b' => decoded.push('\x08'),
                    'e' | 'E' => decoded.push('\x1b'),
                    'f' => decoded.push('\x0c'),
                    'n' => decoded.push('\n'),
                    'r' => decoded.push('\r'),
                    't' => decoded.push('\t'),
                    'v' => decoded.push('\x0b'),
                    '\\' => decoded.push('\\'),
                    '\'' => decoded.push('\''),
                    '"' => decoded.push('"'),
                    '?' => decoded.push('?'),
                    'x' => {
                        let hex = self.read_hex_digits(2);
                        if hex.is_empty() {
                            decoded.push_str("\\x");
                        } else if let Ok(val) = u8::from_str_radix(&hex, 16) {
                            decoded.push(val as char);
                        }
                    }
                    'u' => {
                        let hex = self.read_hex_digits(4);
                        if let Ok(val) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(val) {
                                decoded.push(c);
                            }
                        }
                    }
                    'U' => {
                        let hex = self.read_hex_digits(8);
                        if let Ok(val) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(val) {
                                decoded.push(c);
                            }
                        }
                    }
                    '0'..='7' => {
                        let mut oct = String::new();
                        oct.push(esc);
                        for _ in 0..2 {
                            if let Some(d) = self.peek() {
                                if (b'0'..=b'7').contains(&d) {
                                    oct.push(d as char);
                                    self.pos += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        if let Ok(val) = u8::from_str_radix(&oct, 8) {
                            decoded.push(val as char);
                        }
                    }
                    other => {
                        decoded.push('\\');
                        decoded.push(other);
                    }
                }
            } else {
                let ch = self.next_char();
                decoded.push(ch);
            }
        }

        Err(ParseError {
            message: "unclosed ANSI-C quote".to_string(),
            span: Span::new(start, self.pos),
        })
    }

    fn read_hex_digits(&mut self, max_len: usize) -> String {
        let mut s = String::new();
        while s.len() < max_len {
            if let Some(b) = self.peek() {
                if b.is_ascii_hexdigit() {
                    s.push(b as char);
                    self.pos += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        s
    }

    fn parse_backtick(&mut self) -> Result<WordPart, ParseError> {
        let start = self.pos;
        self.pos += 1; // opening `
        let content_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\\' {
                self.pos += 1;
                if !self.is_eof() {
                    self.pos += 1;
                }
            } else if b == b'`' {
                let raw = self.src[content_start..self.pos].to_string();
                self.pos += 1;
                return Ok(WordPart::CommandSubstitution {
                    raw,
                    span: Span::new(start, self.pos),
                });
            } else {
                self.pos += 1;
            }
        }
        Err(ParseError {
            message: "unclosed backtick command substitution".to_string(),
            span: Span::new(start, self.pos),
        })
    }

    fn parse_dollar_paren(&mut self) -> Result<WordPart, ParseError> {
        let start = self.pos;
        self.pos += 2; // consume $(
        let content_start = self.pos;
        let mut depth = 1usize;
        let mut in_single = false;
        let mut in_double = false;

        while let Some(b) = self.peek() {
            if in_single {
                if b == b'\'' {
                    in_single = false;
                }
                self.pos += 1;
                continue;
            }
            if b == b'\\' {
                self.pos += 1;
                if !self.is_eof() {
                    self.pos += 1;
                }
                continue;
            }
            if in_double {
                if b == b'"' {
                    in_double = false;
                }
                self.pos += 1;
                continue;
            }
            match b {
                b'\'' => {
                    in_single = true;
                    self.pos += 1;
                }
                b'"' => {
                    in_double = true;
                    self.pos += 1;
                }
                b'(' => {
                    depth += 1;
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        let raw = self.src[content_start..self.pos].to_string();
                        self.pos += 1;
                        return Ok(WordPart::CommandSubstitution {
                            raw,
                            span: Span::new(start, self.pos),
                        });
                    }
                    self.pos += 1;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }

        Err(ParseError {
            message: "unbalanced command substitution '$('".to_string(),
            span: Span::new(start, self.pos),
        })
    }

    fn parse_process_substitution(&mut self) -> Result<WordPart, ParseError> {
        let start = self.pos;
        let direction = self.bytes[self.pos] as char;
        self.pos += 2; // consume <( or >(
        let content_start = self.pos;
        let mut depth = 1usize;
        let mut in_single = false;
        let mut in_double = false;

        while let Some(b) = self.peek() {
            if in_single {
                if b == b'\'' {
                    in_single = false;
                }
                self.pos += 1;
                continue;
            }
            if b == b'\\' {
                self.pos += 1;
                if !self.is_eof() {
                    self.pos += 1;
                }
                continue;
            }
            if in_double {
                if b == b'"' {
                    in_double = false;
                }
                self.pos += 1;
                continue;
            }
            match b {
                b'\'' => {
                    in_single = true;
                    self.pos += 1;
                }
                b'"' => {
                    in_double = true;
                    self.pos += 1;
                }
                b'(' => {
                    depth += 1;
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        let raw = self.src[content_start..self.pos].to_string();
                        self.pos += 1;
                        return Ok(WordPart::ProcessSubstitution {
                            direction,
                            raw,
                            span: Span::new(start, self.pos),
                        });
                    }
                    self.pos += 1;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }

        Err(ParseError {
            message: format!("unbalanced process substitution '{direction}('"),
            span: Span::new(start, self.pos),
        })
    }

    fn try_parse_ifs_expansion(&mut self) -> Option<String> {
        let rest = &self.src[self.pos..];
        if let Some(after) = rest.strip_prefix("$IFS") {
            let next_is_ident = after
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if !next_is_ident {
                self.pos += 4;
                return Some("$IFS".to_string());
            }
        }
        None
    }

    fn parse_braced_param(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        self.pos += 2; // consume ${
        let mut depth = 1usize;
        while let Some(b) = self.peek() {
            if b == b'\\' {
                self.pos += 1;
                if !self.is_eof() {
                    self.pos += 1;
                }
                continue;
            }
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    self.pos += 1;
                    return Ok(self.src[start..self.pos].to_string());
                }
            }
            self.pos += 1;
        }
        Err(ParseError {
            message: "unclosed parameter expansion '${'".to_string(),
            span: Span::new(start, self.pos),
        })
    }
}

fn is_ifs_braced_expr(raw: &str) -> bool {
    let inner = raw
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or("");
    if inner == "IFS" {
        return true;
    }
    if let Some(rest) = inner.strip_prefix("IFS") {
        return matches!(
            rest.as_bytes().first(),
            Some(b':' | b'-' | b'=' | b'+' | b'?' | b'#' | b'%' | b'/' | b'[')
        );
    }
    false
}

fn try_split_env_assignment(word: &Word) -> Option<EnvAssignment> {
    let first = match word.parts.first()? {
        WordPart::Unquoted(s) => s,
        _ => return None,
    };
    let eq_idx = first.find('=')?;
    let name = &first[..eq_idx];
    if name.is_empty() {
        return None;
    }
    let mut chars = name.chars();
    let first_ch = chars.next()?;
    if !(first_ch.is_ascii_alphabetic() || first_ch == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }

    let mut value_parts = Vec::new();
    let remainder = &first[eq_idx + 1..];
    if !remainder.is_empty() {
        value_parts.push(WordPart::Unquoted(remainder.to_string()));
    }
    value_parts.extend(word.parts.iter().skip(1).cloned());

    let value_start = word.span.start + eq_idx + 1;
    Some(EnvAssignment {
        name: name.to_string(),
        value: Word {
            parts: value_parts,
            span: Span::new(value_start, word.span.end),
        },
        span: word.span,
    })
}
