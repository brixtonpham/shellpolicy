"""Fail-closed POSIX/Bash shell command parser, canonicalizer, and security policy evaluator."""

from shellpolicy._core import Policy, canonicalize, evaluate

__version__ = "0.1.0"
__all__ = ["Policy", "canonicalize", "evaluate", "__version__"]
