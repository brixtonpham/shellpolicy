use napi::bindgen_prelude::*;
use napi_derive::napi;

#[napi(object)]
pub struct PolicyOptions {
    pub workspace_root: Option<String>,
    pub allow_commands: Option<Vec<String>>,
    pub deny_commands: Option<Vec<String>>,
    pub ask_commands: Option<Vec<String>>,
    pub fail_closed: Option<bool>,
}

#[napi(object)]
pub struct DecisionResult {
    pub action: String,
    pub rule_id: Option<String>,
    pub canonical_argv: Vec<String>,
    pub ast_span: Option<Vec<u32>>,
    pub bypass_class: Option<String>,
    pub reason: String,
}

#[napi]
pub fn evaluate(command: String, options: Option<PolicyOptions>) -> DecisionResult {
    let policy = match options {
        Some(opts) => shellpolicy::Policy {
            workspace_root: opts.workspace_root,
            allow_commands: opts.allow_commands.unwrap_or_default(),
            deny_commands: opts.deny_commands.unwrap_or_default(),
            ask_commands: opts.ask_commands.unwrap_or_default(),
            fail_closed: opts.fail_closed.unwrap_or(true),
        },
        None => shellpolicy::Policy::default(),
    };

    let d = shellpolicy::evaluate(&command, &policy);
    DecisionResult {
        action: d.action.as_str().to_string(),
        rule_id: d.rule_id,
        canonical_argv: d.canonical_argv,
        ast_span: d.ast_span.map(|(s, e)| vec![s as u32, e as u32]),
        bypass_class: d.bypass_class,
        reason: d.reason,
    }
}

#[napi]
pub fn canonicalize(command: String) -> Result<Vec<Vec<String>>> {
    shellpolicy::canonicalize(&command).map_err(|e| Error::from_reason(e.to_string()))
}
