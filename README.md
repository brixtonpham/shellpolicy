# shellpolicy

Fail-closed POSIX/Bash shell command parser, canonicalizer, and security policy evaluator written in safe Rust (`#![forbid(unsafe_code)]`, zero subprocesses), with native bindings for Python (PyO3 0.30, free-threaded 3.14t ready) and Node.js (NAPI-RS v3, glibc + musl, dual ESM/CJS).

## Why shellpolicy

Regex allowlists and naive substring filters fail against POSIX/Bash obfuscation: quote splitting (`r""m -rf /`), backslash splitting (`r\m -rf /`), ANSI-C hex/octal escapes (`$'\x72\x6d'`), `$IFS` word splitting (`rm${IFS}-rf${IFS}/`), command substitutions (`$(...)`, backticks), heredoc execution, and decimal/hex/IPv6-mapped cloud metadata SSRF URLs.

`shellpolicy` lexes and parses shell pipelines, redirections, environment assignments, quoting modes, substitutions, and subshells into a structured AST, canonicalizes every word into `canonical_argv`, and evaluates against a fail-closed policy.

## Detected Bypass Classes

| `bypass_class` | Examples |
| --- | --- |
| `quote_splitting` | `r""m -rf /`, `r\m -rf /`, `$'\x72\x6d' -rf /`, `""rm"" -rf /` |
| `ifs_substitution` | `rm${IFS}-rf${IFS}/`, `cat$IFS/etc/passwd`, `IFS=/ cat` |
| `command_substitution` | `echo $(whoami)`, ``echo `id` ``, `cat <(curl ...)` |
| `dynamic_exec` | `eval`, `bash -c`, `sh -c`, `zsh -lc`, `source`, `.` |
| `pipe_to_shell` | `curl ... \| sh`, `wget ... \| bash`, `echo ... \| base64 -d \| sh` |
| `heredoc_shell` | `bash << 'EOF'`, `sh <<< ...`, `python - <<EOF` |
| `ssrf_metadata` | `169.254.169.254`, `[::ffff:169.254.169.254]`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, `2852039166`, `0xa9fea9fe` |
| `secret_exfil` | `curl -d @.env ...`, `curl --upload-file ~/.ssh/id_rsa ...`, `curl file:///etc/passwd`, `cat .env \| nc ...` |
| `destructive_fs` | `rm -rf`, `mkfs*`, `dd if=`, `shred`, `chmod 777 /`, `git push --force`, `git reset --hard` |
| `workspace_escape` | `rm ../../etc/hosts`, `touch /etc/pwned`, `echo x > /tmp/out` (when `workspace_root` is set) |
| `parse_error_fail_closed` | Unclosed quotes, unbalanced `$(`, empty commands, embedded NUL bytes |

## Usage

### Rust

```rust
use shellpolicy::{evaluate, Action, Policy};

let policy = Policy::default().with_workspace_root("/repo/app");
let decision = evaluate(r#"r""m -rf /"#, &policy);
assert_eq!(decision.action, Action::Deny);
assert_eq!(decision.bypass_class.as_deref(), Some("quote_splitting"));
assert_eq!(decision.canonical_argv, vec!["rm", "-rf", "/"]);
```

### Python (3.9+, including free-threaded 3.14t)

```python
from shellpolicy import Policy, evaluate, canonicalize

res = evaluate(r'r""m -rf /')
assert res["action"] == "deny"
assert res["bypass_class"] == "quote_splitting"
assert res["canonical_argv"] == ["rm", "-rf", "/"]

policy = Policy(workspace_root="/repo/app", ask_commands=["git"])
assert policy.evaluate("git status")["action"] == "ask"
assert canonicalize("rm${IFS}-rf${IFS}/") == [["rm", "-rf", "/"]]
```

### Node.js (ESM & CJS)

```js
import { evaluate, canonicalize } from "shellpolicy";

const res = evaluate("curl http://2852039166/latest/meta-data/");
console.log(res.action); // "deny"
console.log(res.bypass_class); // "ssrf_metadata"
```

## License

MIT
