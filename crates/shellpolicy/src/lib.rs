#![forbid(unsafe_code)]

//! `shellpolicy` is a fail-closed POSIX/Bash shell command parser,
//! canonicalizer, and security policy evaluator with zero subprocesses.

pub mod ast;
pub mod canonicalize;
pub mod lexer;
pub mod policy;
pub mod ssrf;

pub use ast::{
    CommandNode, EnvAssignment, ListOp, ParseError, Pipeline, Program, Redirection,
    RedirectionKind, SimpleCommand, Span, Statement, Word, WordPart,
};
pub use canonicalize::{canonicalize, canonicalize_program, canonicalize_simple_command};
pub use lexer::parse_program;
pub use policy::{evaluate, Action, Decision, Policy};
pub use ssrf::detect_ssrf_metadata;
