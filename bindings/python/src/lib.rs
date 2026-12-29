use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

fn decision_to_pydict(py: Python<'_>, d: shellpolicy::Decision) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("action", d.action.as_str())?;
    dict.set_item("rule_id", d.rule_id)?;
    dict.set_item("canonical_argv", d.canonical_argv)?;
    dict.set_item("ast_span", d.ast_span)?;
    dict.set_item("bypass_class", d.bypass_class)?;
    dict.set_item("reason", d.reason)?;
    Ok(dict.unbind())
}

fn build_policy(
    workspace_root: Option<String>,
    allow_commands: Option<Vec<String>>,
    deny_commands: Option<Vec<String>>,
    ask_commands: Option<Vec<String>>,
    fail_closed: bool,
) -> shellpolicy::Policy {
    shellpolicy::Policy {
        workspace_root,
        allow_commands: allow_commands.unwrap_or_default(),
        deny_commands: deny_commands.unwrap_or_default(),
        ask_commands: ask_commands.unwrap_or_default(),
        fail_closed,
    }
}

/// Immutable, thread-safe shell security policy.
#[pyclass(frozen)]
pub struct Policy {
    inner: shellpolicy::Policy,
}

#[pymethods]
impl Policy {
    #[new]
    #[pyo3(signature = (*, workspace_root=None, allow_commands=None, deny_commands=None, ask_commands=None, fail_closed=true))]
    fn new(
        workspace_root: Option<String>,
        allow_commands: Option<Vec<String>>,
        deny_commands: Option<Vec<String>>,
        ask_commands: Option<Vec<String>>,
        fail_closed: bool,
    ) -> Self {
        Self {
            inner: build_policy(
                workspace_root,
                allow_commands,
                deny_commands,
                ask_commands,
                fail_closed,
            ),
        }
    }

    #[getter]
    fn workspace_root(&self) -> Option<String> {
        self.inner.workspace_root.clone()
    }

    #[getter]
    fn allow_commands(&self) -> Vec<String> {
        self.inner.allow_commands.clone()
    }

    #[getter]
    fn deny_commands(&self) -> Vec<String> {
        self.inner.deny_commands.clone()
    }

    #[getter]
    fn ask_commands(&self) -> Vec<String> {
        self.inner.ask_commands.clone()
    }

    #[getter]
    fn fail_closed(&self) -> bool {
        self.inner.fail_closed
    }

    /// Evaluate a shell command string against this policy.
    fn evaluate(&self, py: Python<'_>, command: &str) -> PyResult<Py<PyDict>> {
        let decision = py.detach(|| self.inner.evaluate(command));
        decision_to_pydict(py, decision)
    }
}

/// Evaluate a shell command string against a policy.
#[pyfunction]
#[pyo3(signature = (command, *, workspace_root=None, allow_commands=None, deny_commands=None, ask_commands=None, fail_closed=true))]
fn evaluate(
    py: Python<'_>,
    command: &str,
    workspace_root: Option<String>,
    allow_commands: Option<Vec<String>>,
    deny_commands: Option<Vec<String>>,
    ask_commands: Option<Vec<String>>,
    fail_closed: bool,
) -> PyResult<Py<PyDict>> {
    let policy = build_policy(
        workspace_root,
        allow_commands,
        deny_commands,
        ask_commands,
        fail_closed,
    );
    let decision = py.detach(|| shellpolicy::evaluate(command, &policy));
    decision_to_pydict(py, decision)
}

/// Parse and canonicalize all commands in a shell command string.
#[pyfunction]
fn canonicalize(py: Python<'_>, command: &str) -> PyResult<Vec<Vec<String>>> {
    py.detach(|| shellpolicy::canonicalize(command))
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule(gil_used = false)]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Policy>()?;
    m.add_function(wrap_pyfunction!(evaluate, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize, m)?)?;
    Ok(())
}
