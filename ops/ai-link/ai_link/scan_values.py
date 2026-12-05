"""Diff-aware credential-value scanner safe for durable quarantine metadata."""

from __future__ import annotations

import ast
import hashlib
import re
import tokenize
from io import StringIO
from dataclasses import dataclass


_BEARER = re.compile(r"(?:Bearer\s+)[A-Za-z0-9._~+/-]{12,}")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s/:@]+:[^\s@/]+@")
_AUTH = re.compile(r"(?:^|\n)\s*(?:Authorization|Proxy-Authorization)\s*:\s*(?:Bearer|Basic)\s+\S{12,}", re.I)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
_HEX_DIGEST = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_MODULE_PATH = re.compile(
    r"^\s*(?:import|export)\s+(?:type\s+)?"
    r"(?:[A-Za-z_$][\w$]*\s*(?:,\s*)?)?"
    r"(?:\{[\w$,\s]*\}|\*\s+as\s+[A-Za-z_$][\w$]*)?\s+from\s*"
    r"(?P<quote>['\"])(?P<path>(?:@/|\./|\.\./)"
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)(?P=quote)"
)


@dataclass(frozen=True)
class Finding:
    relative_path: str
    line: int
    rule_id: str
    value_shape: str
    matched_value_sha256: str
    span_length: int

    def json(self) -> dict[str, object]:
        return self.__dict__.copy()


def _literal_text(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = [item.value for item in node.values if isinstance(item, ast.Constant) and isinstance(item.value, str)]
        return "".join(parts) or None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _literal_text(node.left), _literal_text(node.right)
        return left + right if left is not None and right is not None else None
    return None


def _shape(node: ast.AST) -> str:
    if isinstance(node, ast.JoinedStr):
        return "f-string-literal"
    return "literal"


def _matches(text: str, *, module_path: bool = False) -> tuple[str, str] | None:
    for rule, pattern in (("bearer", _BEARER), ("pem", _PEM), ("jwt", _JWT), ("uri-credentials", _URI), ("authorization", _AUTH)):
        match = pattern.search(text)
        if match:
            return rule, match.group(0)
    path = _MODULE_PATH.match(text) if module_path else None
    for match in _BASE64.finditer(text):
        value = match.group(0)
        # A static local module path is source syntax, not one encoded value.
        # Still inspect long individual segments and every byte outside it.
        if (path and path.start("path") <= match.start()
                and match.end() <= path.end("path")
                and not any(_BASE64.search(part) for part in path["path"].split("/"))):
            continue
        # Git object ids and normal content hashes are evidence, not secrets.
        if not _HEX_DIGEST.fullmatch(value):
            return "base64", value
    return None


def scan_python_values(source: str, relative_path: str) -> list[Finding]:
    """Find Python string values without treating identifier names as values.

    Values occur in more places than assignments: an allowlisted endpoint can
    be in a list, a positional call argument, an annotation default, or a
    returned mapping.  Walking literal expressions catches those uniformly;
    names, comments and source syntax never become evidence.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    candidates: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            candidates.append(node)
        elif isinstance(node, (ast.JoinedStr, ast.BinOp)):
            candidates.append(node)
    seen: set[tuple[int, str, str]] = set()
    for candidate in candidates:
        text = _literal_text(candidate)
        if text is None:
            continue
        match = _matches(text)
        if match is None:
            continue
        rule, raw = match
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        key = (getattr(candidate, "lineno", 1), rule, digest)
        if key in seen:
            continue
        seen.add(key)
        findings.append(Finding(relative_path, key[0], rule, _shape(candidate), digest, len(raw.encode("utf-8"))))
    return findings


def _tokenized_python_values(source: str, relative_path: str) -> list[Finding]:
    """Safe fallback for partial diff hunks: only STRING tokens count as values."""
    findings: list[Finding] = []
    try:
        tokens = tokenize.generate_tokens(StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.STRING:
                continue
            try:
                value = ast.literal_eval(token.string)
            except (SyntaxError, ValueError):
                continue
            if not isinstance(value, str):
                continue
            match = _matches(value)
            if match is None:
                continue
            rule, raw = match
            findings.append(Finding(relative_path, token.start[0], rule, "string-token", hashlib.sha256(raw.encode("utf-8")).hexdigest(), len(raw.encode("utf-8"))))
    except (tokenize.TokenError, IndentationError):
        pass
    return findings


def scan_unified_diff(source: str, relative_path: str) -> list[Finding]:
    """Scan values on every added line, with AST semantics for Python.

    A diff can contain many files.  Python benefits from AST value semantics,
    while every other added line still crosses the publication boundary and
    therefore receives the same value-shape scan.
    """
    added: dict[str, list[str]] = {}
    current_path = relative_path
    for line in source.splitlines():
        if line.startswith("+++ "):
            path = line[4:].split("\t", 1)[0]
            current_path = path[2:] if path.startswith("b/") else path
        elif line.startswith("@@"):
            continue
    result: list[Finding] = []
    for line in source.splitlines():
        if line.startswith("+++ "):
            path = line[4:].split("\t", 1)[0]
            current_path = path[2:] if path.startswith("b/") else path
        elif line.startswith("+") and not line.startswith("+++"):
            added.setdefault(current_path, []).append(line[1:])
    for path, lines in added.items():
        if path.endswith(".py"):
            findings = scan_python_values("\n".join(lines) + "\n", path)
            if findings:
                result.extend(findings)
                continue
            tokenized = _tokenized_python_values("\n".join(lines) + "\n", path)
            if tokenized:
                result.extend(tokenized)
            # Python comments and identifiers are intentionally not values.
            # Tokenization is enough for incomplete hunks without widening to
            # a raw-line scan that would turn a comment into a false finding.
            continue
        # Invalid/partial Python hunks and all non-Python files land here.
        # Matching values rather than identifiers avoids false positives for
        # ordinary path/environment expressions.
        for number, line in enumerate(lines, 1):
            match = _matches(line, module_path=path.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")))
            if match:
                rule, raw = match
                result.append(Finding(path, number, rule, "diff-line", hashlib.sha256(raw.encode("utf-8")).hexdigest(), len(raw.encode("utf-8"))))
    return result
