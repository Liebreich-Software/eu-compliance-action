"""Zero-egress O(N) zero-ReDoS GitHub Actions & AI-Reviewer CI supply-chain scanner (pure Python stdlib).

Aligned 1:1 with ZeroCI v1.2.1 (`Liebreich-Software/zeroci@v1`) for the 2027-01 live CI attack classes:
- `ZC-GHA-001` (CWE-829): Unpinned third-party `uses:` mutable branches (`@main`/`@master`) & mutable tags (`@v1`)
- `ZC-GHA-002` (CWE-94):  `pull_request_target` / unguarded `issue_comment` untrusted PR head/fork checkout
- `ZC-GHA-003` (CWE-78):  Direct shell / `actions/github-script` interpolation of untrusted PR/issue/comment expressions
- `ZC-GHA-010` (CWE-494): Piped & direct remote execution (`curl|sh`, `wget|bash`, multiline `curl \\ | sudo -E bash`, `bash <(curl ...)`, `eval "$(curl ...)"`, `irm|iex`)
- `ZC-GHA-013` (CWE-863): Unauthenticated `issue_comment` / `slash-command-dispatch` privileged workflow execution
- `ZC-GHA-014` (CWE-77/94): Unsafe AI-reviewer CI execution (`--dangerously-skip-permissions`, `--yolo`, untrusted PR/comment prompt injection)
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

MAX_WORKFLOW_BYTES = 2 * 1024 * 1024

SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
DIGEST64_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
MUTABLE_BRANCH_RE = re.compile(
    r"^(?:main|master|head|dev|develop|latest|nightly|canary|beta|edge|trunk)$",
    re.IGNORECASE,
)
UNTRUSTED_TOKEN_RE = re.compile(
    r"\b(github\.event\.(?:"
    r"issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.(?:ref|label|repo\.(?:default_branch|name|full_name)))|"
    r"comment\.body|"
    r"review\.body|"
    r"review_comment\.(?:body|diff_hunk)|"
    r"discussion\.(?:title|body)|"
    r"head_commit\.(?:message|author\.(?:name|email))|"
    r"workflow_run\.(?:head_branch|display_title|head_commit\.message)"
    r")|github\.head_ref)\b",
    re.IGNORECASE,
)
GH_PR_CHECKOUT_RE = re.compile(r"(?:^|[;&|\s])gh\s+pr\s+checkout\b", re.IGNORECASE)
GIT_FETCH_PR_RE = re.compile(r"(?:^|[;&|\s])git\s+fetch\b[^\n]{0,160}\bpull/[^\s/]+/(?:head|merge)\b", re.IGNORECASE)
SLASH_DISPATCH_RE = re.compile(r"slash-command-dispatch@", re.IGNORECASE)
AI_ACTION_RE = re.compile(
    r"(?:claude-code-action|codex-action|run-gemini-cli|gemini-cli-action|copilot-swe|pr-agent|coderabbit|aider|ai-pr-review|ai-review)",
    re.IGNORECASE,
)
AI_CLI_RE = re.compile(r"(?:^|[;&|\s])(?:claude|codex|gemini|aider|opencode|goose)(?:\s|$)", re.IGNORECASE)
UNSAFE_AI_FLAG_RE = re.compile(
    r"(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--approval-mode(?:=|\s+)yolo|--yolo\b)",
    re.IGNORECASE,
)
ACTOR_AUTH_GUARD_RE = re.compile(
    r"(?:author_association|github\.actor\s*[!=]=|github\.triggering_actor\s*[!=]=|outputs\.dispatched|check-permission|has_write|is_maintainer|is_member|is_collaborator|team_membership|authorized)",
    re.IGNORECASE,
)
AI_PROMPT_KEYS = frozenset(
    {"prompt", "direct_prompt", "custom_instructions", "instructions", "system_prompt", "user_prompt", "message"}
)
SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "ash", "dash", "ksh", "python", "python3", "node", "perl", "ruby", "pwsh", "powershell"}
)
SHELL_WRAPPERS = frozenset({"sudo", "env", "command"})
PS_EXEC_BINS = frozenset({"iex", "invoke-expression"})
CURL_LHS_RE = re.compile(r"\b(?:curl|wget|fetch|lwp-download)\b", re.IGNORECASE)
PS_LHS_RE = re.compile(r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget)\b", re.IGNORECASE)
PROC_SUB_LHS_RE = re.compile(
    r"(?:^|[;&|\s])(?:(?:/(?:usr/(?:local/)?)?bin/)?(?:sh|bash|zsh|ash|dash|ksh)|source|\.)\s*$",
    re.IGNORECASE,
)
PROC_SUB_RHS_RE = re.compile(r"^\s*(?:curl|wget|fetch)\b", re.IGNORECASE)
EVAL_RHS_RE = re.compile(r"^\s+[\"']?(?:\$\(|`)\s*(?:curl|wget|fetch)\b", re.IGNORECASE)


def _strip_comment(line: str) -> str:
    if "#" not in line:
        return line.rstrip()
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and in_double:
            i += 2
            continue
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in " \t":
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unquote(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _get_indent(line: str) -> int:
    n = 0
    for ch in line:
        if ch == " ":
            n += 1
        else:
            break
    return n


def _parse_kv(trimmed: str) -> tuple[str, str] | None:
    if not trimmed:
        return None
    if trimmed[0] in ('"', "'"):
        q = trimmed[0]
        end = trimmed.find(q, 1)
        if end <= 1:
            return None
        rest = trimmed[end + 1 :].lstrip()
        if not rest.startswith(":"):
            return None
        after = rest[1:]
        if after and after[0] not in " \t":
            return None
        return trimmed[1:end], after.strip()
    colon = trimmed.find(":")
    while colon != -1:
        if colon > 0 and (colon + 1 == len(trimmed) or trimmed[colon + 1] in " \t"):
            key = trimmed[:colon].strip()
            if key and not any(ch in key for ch in " \t[]{}#"):
                return key, trimmed[colon + 1 :].strip()
            return None
        colon = trimmed.find(":", colon + 1)
    return None


def _is_block_scalar(val: str) -> bool:
    s = val.strip()
    if not s or len(s) > 3 or s[0] not in ("|", ">"):
        return False
    rest = s[1:]
    if rest and rest[0] in ("+", "-"):
        rest = rest[1:]
    return rest == "" or (len(rest) == 1 and rest in "123456789")


def _classify_pipe_rhs(rhs: str) -> str | None:
    idx = 0
    n = len(rhs)
    saw_wrapper = False
    for _ in range(10):
        while idx < n and rhs[idx] in " \t":
            idx += 1
        if idx >= n:
            break
        start = idx
        while idx < n and rhs[idx] not in " \t;&|)\r\n":
            idx += 1
        if idx == start:
            break
        tok = rhs[start:idx].lower()
        if tok in SHELL_WRAPPERS:
            saw_wrapper = True
            continue
        if saw_wrapper and ((tok.startswith("-") and len(tok) <= 24) or "=" in tok):
            continue
        base = tok.rsplit("/", 1)[-1]
        if base in SHELL_INTERPRETERS:
            return "shell"
        if base in PS_EXEC_BINS:
            return "powershell"
        return None
    return None


def has_pipe_to_shell(text: str) -> bool:
    """Strictly O(N) zero-ReDoS detector for piped/direct remote shell execution."""
    n = len(text)
    pipe = text.find("|")
    while pipe != -1:
        if pipe + 1 < n and text[pipe + 1] == "|":
            pipe = text.find("|", pipe + 2)
            continue
        r = pipe + 1
        while r < n and text[r] in " \t":
            r += 1
        kind = _classify_pipe_rhs(text[r : min(n, r + 96)])
        if kind is not None:
            prev_pipe = text.rfind("|", 0, pipe)
            prev_nl = text.rfind("\n", 0, pipe)
            start = max(0, pipe - 260, prev_pipe + 1, prev_nl + 1)
            lhs = text[start:pipe]
            if kind == "shell" and CURL_LHS_RE.search(lhs):
                return True
            if kind == "powershell" and PS_LHS_RE.search(lhs):
                return True
        pipe = text.find("|", pipe + 1)

    ps = text.find("<(")
    while ps != -1:
        lhs = text[max(0, ps - 64) : ps]
        rhs = text[ps + 2 : min(n, ps + 64)]
        if PROC_SUB_LHS_RE.search(lhs) and PROC_SUB_RHS_RE.search(rhs):
            return True
        ps = text.find("<(", ps + 2)

    ev = text.find("eval")
    while ev != -1:
        before_ok = ev == 0 or not (text[ev - 1].isalnum() or text[ev - 1] == "_")
        if before_ok and ev + 4 < n and text[ev + 4] in " \t":
            if EVAL_RHS_RE.search(text[ev + 4 : min(n, ev + 96)]):
                return True
        ev = text.find("eval", ev + 4)
    return False


def find_untrusted_expr(text: str) -> tuple[str, str] | None:
    """Strictly O(N) zero-ReDoS detector for untrusted `${{ github.event.* }}` / `${{ github.head_ref }}`."""
    pos = text.find("${{")
    while pos != -1:
        end = text.find("}}", pos + 3)
        if end == -1:
            return None
        last_open = text.rfind("${{", pos, end)
        start = last_open if last_open > pos else pos
        inner = text[start + 3 : end].strip()
        if len(inner) <= 512 and "github." in inner.lower():
            m = UNTRUSTED_TOKEN_RE.search(inner)
            if m:
                return text[start : end + 2], m.group(1)
            low = inner.lower()
            c_idx = low.find("github.event.commits[")
            if c_idx != -1:
                close = low.find("]", c_idx + 21)
                if close != -1 and close - c_idx <= 64:
                    tail = low[close + 1 :]
                    for suffix in (".message", ".author.name", ".author.email"):
                        if tail.startswith(suffix):
                            return text[start : end + 2], inner[c_idx : close + 1 + len(suffix)]
        pos = text.find("${{", end + 2)
    return None


def _has_untrusted_head_ref(ref_val: str) -> bool:
    low = ref_val.lower()
    for needle in (
        "github.event.pull_request.head.sha",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.pull_request.merge_commit_sha",
        "github.head_ref",
    ):
        if needle in low:
            return True
    pos = low.find("refs/pull/${{")
    while pos != -1:
        close = low.find("}}", pos + 13)
        if close == -1:
            return False
        after = low[close + 2 : close + 8]
        if after.startswith("/head") or after.startswith("/merge"):
            return True
        pos = low.find("refs/pull/${{", close + 2)
    return False


def _join_shell_continuations(run_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    parts: list[str] | None = None
    start_line = 0
    for line_no, txt in run_lines:
        stripped = txt.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if parts is None:
            start_line = line_no
            if stripped.endswith("\\"):
                parts = [stripped[:-1].rstrip()]
            else:
                out.append((line_no, txt))
        elif stripped.endswith("\\"):
            parts.append(stripped[:-1].rstrip())
        else:
            parts.append(stripped)
            out.append((start_line, " ".join(parts)))
            parts = None
    if parts:
        out.append((start_line, " ".join(parts)))
    return out


def _read_block_scalar(lines: list[str], start_idx: int, parent_indent: int) -> tuple[list[tuple[int, str]], int]:
    body: list[tuple[int, str]] = []
    block_indent: int | None = None
    i = start_idx + 1
    n = len(lines)
    while i < n:
        raw = lines[i]
        if not raw.strip():
            if block_indent is not None:
                body.append((i + 1, ""))
            i += 1
            continue
        ind = _get_indent(raw)
        if ind <= parent_indent:
            break
        if block_indent is None:
            block_indent = ind
        if ind < block_indent:
            break
        body.append((i + 1, raw[block_indent:]))
        i += 1
    return body, i


def _find_block_end(toks: list[tuple[int, str, str, int]], start_idx: int, parent_indent: int) -> int:
    i = start_idx
    n = len(toks)
    while i < n:
        _, _, trimmed, ind = toks[i]
        if trimmed and ind <= parent_indent:
            break
        i += 1
    return i


def _parse_permissions(toks: list[tuple[int, str, str, int]], idx: int, end_idx: int, inline_val: str) -> tuple[bool, bool]:
    """Returns (write_all, any_write)."""
    val = inline_val.strip()
    if val:
        low = _unquote(val).lower()
        if low == "write-all":
            return True, True
        if low == "read-all" or low == "{}":
            return False, False
        if val.startswith("{") and val.endswith("}"):
            any_w = ": write" in low or ":write" in low
            return False, any_w
        return False, False
    any_w = False
    for j in range(idx + 1, end_idx):
        _, _, tr, _ = toks[j]
        if not tr:
            continue
        kv = _parse_kv(tr)
        if kv and _unquote(kv[1]).lower() == "write":
            any_w = True
    return False, any_w


def _parse_triggers(toks: list[tuple[int, str, str, int]], idx: int, end_idx: int, inline_val: str) -> set[str]:
    triggers: set[str] = set()
    val = inline_val.strip()
    if val:
        if val.startswith("[") and val.endswith("]"):
            for item in val[1:-1].split(","):
                tok = _unquote(item).lower()
                if tok:
                    triggers.add(tok)
        elif val.startswith("{") and val.endswith("}"):
            for item in val[1:-1].split(","):
                kv = _parse_kv(item.strip())
                if kv:
                    triggers.add(kv[0].lower())
        else:
            triggers.add(_unquote(val).lower())
        return triggers
    base_ind: int | None = None
    for j in range(idx + 1, end_idx):
        _, _, tr, ind = toks[j]
        if not tr:
            continue
        if base_ind is None:
            base_ind = ind
        if ind == base_ind and not tr.startswith("-"):
            kv = _parse_kv(tr)
            if kv:
                triggers.add(kv[0].lower())
    return triggers


def _scan_workflow_text(content: str, rel_path: str, *, require_sha: bool = True) -> list[dict[str, Any]]:
    raw_lines = content.splitlines()
    toks: list[tuple[int, str, str, int]] = []
    for idx, raw in enumerate(raw_lines):
        clean = _strip_comment(raw)
        toks.append((idx + 1, raw, clean.strip(), _get_indent(raw)))

    findings: list[dict[str, Any]] = []
    triggers: set[str] = set()
    top_perms_found = False
    top_any_write = False
    jobs_range: tuple[int, int] | None = None
    composite_steps_range: tuple[int, int, int] | None = None

    i = 0
    n = len(toks)
    while i < n:
        _, _, tr, ind = toks[i]
        if not tr or ind != 0 or tr.startswith("-"):
            i += 1
            continue
        kv = _parse_kv(tr)
        if not kv:
            i += 1
            continue
        end_idx = _find_block_end(toks, i + 1, 0)
        key, val = kv
        if key == "on":
            triggers = _parse_triggers(toks, i, end_idx, val)
        elif key == "permissions":
            top_perms_found = True
            _, top_any_write = _parse_permissions(toks, i, end_idx, val)
        elif key == "jobs":
            jobs_range = (i + 1, end_idx)
        elif key == "runs":
            for r in range(i + 1, end_idx):
                _, _, rtr, rind = toks[r]
                if not rtr:
                    continue
                rkv = _parse_kv(rtr)
                if rkv and rkv[0] == "steps":
                    s_end = _find_block_end(toks, r + 1, rind)
                    composite_steps_range = (r + 1, s_end, rind)
                    break
        i = max(i + 1, end_idx)

    is_pr_target = "pull_request_target" in triggers
    is_issue_comment = bool(triggers & {"issue_comment", "discussion_comment", "pull_request_review_comment"})
    is_untrusted = bool(triggers & {"pull_request", "pull_request_target", "issue_comment", "discussion_comment", "pull_request_review_comment", "workflow_run", "fork"})

    def add(rule_id: str, severity: str, cwe: str, line: int, title: str, message: str, remediation: str) -> None:
        findings.append(
            {
                "ruleId": rule_id,
                "severity": severity,
                "cwe": cwe,
                "file": rel_path,
                "line": max(1, line),
                "title": title,
                "message": message,
                "remediation": remediation,
            }
        )

    def check_uses_ref(ref_raw: str, line_no: int) -> None:
        ref = ref_raw.strip()
        if not ref or ref.startswith("./"):
            return
        if ref.startswith("docker://"):
            if not DIGEST64_RE.search(ref):
                add(
                    "ZC-GHA-001",
                    "error" if require_sha else "warning",
                    "CWE-829",
                    line_no,
                    "Unpinned Docker Action image",
                    f"Docker action '{ref}' lacks an immutable @sha256 digest.",
                    "Pin to docker://<image>@sha256:<64-hex-digest>.",
                )
            return
        if "@" not in ref:
            add(
                "ZC-GHA-001",
                "error" if require_sha else "warning",
                "CWE-829",
                line_no,
                "Action missing immutable SHA pin",
                f"Action '{ref}' does not specify a 40-character commit SHA.",
                "Pin to owner/repo@<40-char-commit-sha> # vX.",
            )
            return
        name_part, tag_part = ref.rsplit("@", 1)
        if not SHA40_RE.match(tag_part):
            is_branch = bool(MUTABLE_BRANCH_RE.match(tag_part))
            add(
                "ZC-GHA-001",
                "error" if require_sha else "warning",
                "CWE-829",
                line_no,
                "Unpinned third-party Action using mutable branch ref" if is_branch else "Unpinned third-party Action mutable tag",
                f"Action '{ref}' uses mutable ref '{tag_part}' instead of an immutable 40-character commit SHA.",
                f"Pin '{name_part}@<40-char-commit-sha> # {tag_part}'.",
            )

    def parse_steps(start_idx: int, end_idx: int) -> list[dict[str, Any]]:
        steps: list[dict[str, Any]] = []
        item_ind: int | None = None
        si = start_idx
        while si < end_idx:
            line_no, _, tr, ind = toks[si]
            if not tr:
                si += 1
                continue
            if tr.startswith("-"):
                if item_ind is None:
                    item_ind = ind
                if ind == item_ind:
                    sj = si + 1
                    while sj < end_idx:
                        _, _, ntr, nind = toks[sj]
                        if ntr and (nind < item_ind or (nind == item_ind and ntr.startswith("-"))):
                            break
                        sj += 1
                    step: dict[str, Any] = {
                        "line": line_no,
                        "ifExpr": "",
                        "uses": "",
                        "usesLine": line_no,
                        "runLines": [],
                        "withMap": {},
                    }

                    def handle_kv(k: str, v: str, cur_idx: int, field_ind: int) -> int:
                        if k == "if":
                            step["ifExpr"] = _unquote(v)
                        elif k == "uses":
                            step["uses"] = _unquote(v)
                            step["usesLine"] = toks[cur_idx][0]
                        elif k == "run":
                            if _is_block_scalar(v):
                                blk, nxt = _read_block_scalar(raw_lines, cur_idx, field_ind)
                                step["runLines"].extend(blk)
                                return min(sj - 1, nxt - 1)
                            if v:
                                step["runLines"].append((toks[cur_idx][0], _unquote(v)))
                        elif k == "with":
                            w_end = min(_find_block_end(toks, cur_idx + 1, field_ind), sj)
                            w_base: int | None = None
                            wi = cur_idx + 1
                            while wi < w_end:
                                w_line, _, wtr, wind = toks[wi]
                                if not wtr:
                                    wi += 1
                                    continue
                                if w_base is None:
                                    w_base = wind
                                if wind != w_base or wtr.startswith("-"):
                                    wi += 1
                                    continue
                                wkv = _parse_kv(wtr)
                                if wkv:
                                    wk, wv = wkv[0].lower(), wkv[1]
                                    if _is_block_scalar(wv):
                                        blk, nxt = _read_block_scalar(raw_lines, wi, w_base)
                                        step["withMap"][wk] = {
                                            "val": "\n".join(x[1] for x in blk),
                                            "line": w_line,
                                            "lines": blk,
                                        }
                                        wi = min(w_end, nxt)
                                        continue
                                    uval = _unquote(wv)
                                    step["withMap"][wk] = {"val": uval, "line": w_line, "lines": [(w_line, uval)]}
                                wi += 1
                            return w_end - 1
                        return cur_idx

                    after_dash = tr[1:].strip()
                    scan_start = si + 1
                    if after_dash:
                        kv0 = _parse_kv(after_dash)
                        if kv0:
                            consumed = handle_kv(kv0[0], kv0[1], si, ind + 2)
                            if consumed > si:
                                scan_start = consumed + 1
                    body_ind: int | None = None
                    sk = scan_start
                    while sk < sj:
                        _, _, ktr, kind = toks[sk]
                        if not ktr:
                            sk += 1
                            continue
                        if body_ind is None:
                            body_ind = kind
                        if kind == body_ind and not ktr.startswith("-"):
                            kvk = _parse_kv(ktr)
                            if kvk:
                                sk = handle_kv(kvk[0], kvk[1], sk, body_ind)
                        sk += 1
                    steps.append(step)
                    si = sj
                    continue
            si += 1
        return steps

    def audit_steps(steps: list[dict[str, Any]], *, has_job_auth: bool, has_elevated_write: bool) -> None:
        saw_slash_dispatch = False
        slash_warned = False
        unauth_ai_warned = False
        for step in steps:
            step_auth = has_job_auth or bool(ACTOR_AUTH_GUARD_RE.search(step["ifExpr"]))
            if saw_slash_dispatch and not slash_warned and not step_auth:
                slash_warned = True
                add(
                    "ZC-GHA-013",
                    "error",
                    "CWE-863",
                    step["line"],
                    "Unauthenticated step after slash-command-dispatch",
                    "slash-command-dispatch exits 0 for unauthorized commenters; subsequent step lacks outputs.dispatched or author_association guard.",
                    "Gate follow-up steps with 'if: steps.<id>.outputs.dispatched == \"true\"' or restrict author_association.",
                )
            uses = step["uses"]
            if uses:
                check_uses_ref(uses, step["usesLine"])
                low_uses = uses.lower()
                if SLASH_DISPATCH_RE.search(low_uses):
                    saw_slash_dispatch = True
                if low_uses.startswith("actions/checkout@"):
                    ref_entry = step["withMap"].get("ref")
                    repo_entry = step["withMap"].get("repository")
                    ref_val = ref_entry["val"] if ref_entry else ""
                    repo_val = repo_entry["val"] if repo_entry else ""
                    if is_pr_target and (
                        (ref_val and _has_untrusted_head_ref(ref_val))
                        or ("github.event.pull_request.head.repo" in repo_val.lower())
                    ):
                        add(
                            "ZC-GHA-002",
                            "error",
                            "CWE-94",
                            (ref_entry or repo_entry)["line"],
                            "pull_request_target checks out untrusted PR head",
                            "Workflow combines privileged 'pull_request_target' trigger with untrusted PR head/fork checkout.",
                            "Never checkout untrusted PR head code under pull_request_target.",
                        )
                    elif is_issue_comment and not step_auth and ref_val and _has_untrusted_head_ref(ref_val):
                        add(
                            "ZC-GHA-002",
                            "error",
                            "CWE-94",
                            ref_entry["line"],
                            "issue_comment checks out untrusted PR head without actor gate",
                            "Workflow checks out untrusted PR code on issue_comment without restricting author_association.",
                            "Gate the job by github.event.comment.author_association (OWNER/MEMBER/COLLABORATOR).",
                        )
                if low_uses.startswith("actions/github-script@") and "script" in step["withMap"]:
                    for sl_line, sl_txt in step["withMap"]["script"]["lines"]:
                        hit = find_untrusted_expr(sl_txt)
                        if hit:
                            add(
                                "ZC-GHA-003",
                                "error",
                                "CWE-78",
                                sl_line,
                                "Untrusted expression interpolated in github-script",
                                f"Expression '{hit[0]}' is interpolated directly into JavaScript source.",
                                "Read PR/issue fields from context.payload or process.env.*.",
                            )
                            break
                if AI_ACTION_RE.search(low_uses):
                    if is_issue_comment and not step_auth and not unauth_ai_warned:
                        unauth_ai_warned = True
                        add(
                            "ZC-GHA-013",
                            "error",
                            "CWE-863",
                            step["usesLine"],
                            "Unauthenticated issue_comment triggers AI-reviewer action",
                            f"Action '{uses}' runs on issue_comment without commenter authorization guard.",
                            "Restrict job 'if:' via github.event.comment.author_association.",
                        )
                    for wk, wv in step["withMap"].items():
                        if wk in ("dangerously_skip_permissions", "dangerously-skip-permissions") and wv["val"].lower() == "true":
                            add(
                                "ZC-GHA-014",
                                "error" if (is_untrusted or has_elevated_write) else "warning",
                                "CWE-77",
                                wv["line"],
                                "AI coding agent disables permission/sandbox checks in CI",
                                f"Action '{uses}' sets {wk}: true.",
                                "Disable permission bypass flags and enforce an explicit minimal tool allowlist.",
                            )
                        elif UNSAFE_AI_FLAG_RE.search(wv["val"]):
                            add(
                                "ZC-GHA-014",
                                "error" if (is_untrusted or has_elevated_write) else "warning",
                                "CWE-77",
                                wv["line"],
                                "AI coding agent passes autonomous sandbox-bypass flag",
                                f"Action '{uses}' input '{wk}' uses --dangerously-skip-permissions / --yolo.",
                                "Remove sandbox-bypass flags and use read-only permissions.",
                            )
                        if (is_pr_target or is_issue_comment or has_elevated_write) and wk in AI_PROMPT_KEYS:
                            for pl_line, pl_txt in wv["lines"]:
                                hit = find_untrusted_expr(pl_txt)
                                if hit:
                                    add(
                                        "ZC-GHA-014",
                                        "error",
                                        "CWE-94",
                                        pl_line,
                                        "Untrusted PR/comment input interpolated into AI-reviewer prompt",
                                        f"Expression '{hit[0]}' flows directly into AI action input '{wk}' under privileged context.",
                                        "Run AI review in a read-only job with zero write secrets and delimited env inputs.",
                                    )
                                    break

            for rl_line, txt in _join_shell_continuations(step["runLines"]):
                if "${{" in txt:
                    hit = find_untrusted_expr(txt)
                    if hit:
                        add(
                            "ZC-GHA-003",
                            "error",
                            "CWE-78",
                            rl_line,
                            "Untrusted expression interpolated in run script",
                            f"Expression '{hit[0]}' is directly interpolated into shell execution.",
                            "Bind the expression to a step env: variable and quote \"$VAR\".",
                        )
                if (is_pr_target or (is_issue_comment and not step_auth)) and (
                    GH_PR_CHECKOUT_RE.search(txt) or GIT_FETCH_PR_RE.search(txt)
                ):
                    add(
                        "ZC-GHA-002",
                        "error",
                        "CWE-94",
                        rl_line,
                        "Privileged workflow checks out untrusted PR head via shell",
                        "Shell step runs gh pr checkout / git fetch pull/... under pull_request_target or unguarded issue_comment.",
                        "Gate by author_association and isolate untrusted PR code in a read-only job.",
                    )
                if has_pipe_to_shell(txt):
                    add(
                        "ZC-GHA-010",
                        "error",
                        "CWE-494",
                        rl_line,
                        "Remote script piped directly to shell",
                        "Remote download is executed via pipe, process substitution, eval, or iex without integrity verification.",
                        "Download to file, verify SHA-256 checksum or signature, then execute.",
                    )
                if UNSAFE_AI_FLAG_RE.search(txt):
                    add(
                        "ZC-GHA-014",
                        "error" if (is_untrusted or has_elevated_write) else "warning",
                        "CWE-77",
                        rl_line,
                        "AI coding agent executed with sandbox/permission bypass flag",
                        "Shell step runs an AI coding CLI with --dangerously-skip-permissions or --yolo in CI.",
                        "Remove permission bypass flags and enforce least-privilege tool allowlists.",
                    )
                if is_issue_comment and not step_auth and not unauth_ai_warned and AI_CLI_RE.search(txt):
                    unauth_ai_warned = True
                    add(
                        "ZC-GHA-013",
                        "error",
                        "CWE-863",
                        rl_line,
                        "Unauthenticated issue_comment invokes AI coding CLI",
                        "AI coding CLI runs on issue_comment without checking commenter author_association.",
                        "Require OWNER/MEMBER/COLLABORATOR author_association in job if:.",
                    )

    if composite_steps_range is not None:
        audit_steps(parse_steps(composite_steps_range[0], composite_steps_range[1]), has_job_auth=False, has_elevated_write=False)

    if jobs_range is not None:
        j_start, j_end = jobs_range
        job_ind: int | None = None
        ji = j_start
        while ji < j_end:
            j_line, _, jtr, jind = toks[ji]
            if not jtr:
                ji += 1
                continue
            if job_ind is None:
                job_ind = jind
            if jind != job_ind or jtr.startswith("-"):
                ji += 1
                continue
            jkv = _parse_kv(jtr)
            if not jkv:
                ji += 1
                continue
            job_id = jkv[0]
            block_end = min(_find_block_end(toks, ji + 1, job_ind), j_end)
            job_if = ""
            job_perms_found = False
            job_any_write = False
            job_steps: list[dict[str, Any]] = []
            field_ind: int | None = None
            fi = ji + 1
            while fi < block_end:
                f_line, _, ftr, find_ = toks[fi]
                if not ftr:
                    fi += 1
                    continue
                if field_ind is None:
                    field_ind = find_
                if find_ != field_ind or ftr.startswith("-"):
                    fi += 1
                    continue
                fkv = _parse_kv(ftr)
                if not fkv:
                    fi += 1
                    continue
                f_end = min(_find_block_end(toks, fi + 1, field_ind), block_end)
                fk, fv = fkv
                if fk == "if":
                    job_if = _unquote(fv)
                elif fk == "permissions":
                    job_perms_found = True
                    _, job_any_write = _parse_permissions(toks, fi, f_end, fv)
                elif fk == "uses":
                    check_uses_ref(_unquote(fv), f_line)
                elif fk == "steps":
                    job_steps = parse_steps(fi + 1, f_end)
                fi = max(fi + 1, f_end)

            has_job_auth = bool(ACTOR_AUTH_GUARD_RE.search(job_if))
            effective_write = job_any_write if job_perms_found else (top_any_write if top_perms_found else True)
            uses_slash = any(SLASH_DISPATCH_RE.search(st["uses"]) for st in job_steps if st["uses"])
            if is_issue_comment and not has_job_auth and not uses_slash and effective_write and (top_perms_found or job_perms_found):
                all_guarded = bool(job_steps) and all(ACTOR_AUTH_GUARD_RE.search(st["ifExpr"]) for st in job_steps)
                if not all_guarded:
                    add(
                        "ZC-GHA-013",
                        "error",
                        "CWE-863",
                        j_line,
                        "Unauthenticated issue_comment job runs with write permissions",
                        f"Job '{job_id}' triggers on issue_comment with write permissions and no actor authorization guard.",
                        "Add job-level 'if:' checking github.event.comment.author_association.",
                    )
            audit_steps(job_steps, has_job_auth=has_job_auth, has_elevated_write=effective_write)
            ji = max(ji + 1, block_end)

    return findings


def _discover_workflow_files(repo_root: Path) -> list[Path]:
    root = repo_root.resolve()
    candidates: list[Path] = []
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir() and not wf_dir.is_symlink():
        for p in sorted(wf_dir.iterdir()):
            if p.suffix.lower() in (".yml", ".yaml") and p.is_file() and not p.is_symlink():
                try:
                    resolved = p.resolve()
                    resolved.relative_to(root)
                    if resolved.stat().st_size <= MAX_WORKFLOW_BYTES:
                        candidates.append(resolved)
                except (OSError, ValueError):
                    continue
    for name in ("action.yml", "action.yaml"):
        p = root / name
        if p.is_file() and not p.is_symlink():
            try:
                resolved = p.resolve()
                resolved.relative_to(root)
                if resolved.stat().st_size <= MAX_WORKFLOW_BYTES:
                    candidates.append(resolved)
            except (OSError, ValueError):
                continue
    return candidates


def scan_ci_security(repo_root: Path | str, *, require_sha: bool = True) -> dict[str, Any]:
    """Run 100% local, zero-egress O(N) GitHub Actions & AI-Reviewer CI supply-chain audit."""
    root = Path(repo_root).resolve()
    files = _discover_workflow_files(root)
    findings: list[dict[str, Any]] = []
    file_hashes: list[dict[str, Any]] = []

    for path in files:
        rel = path.relative_to(root).as_posix()
        raw_bytes = path.read_bytes()
        file_hashes.append({"file": rel, "bytes": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()})
        text = raw_bytes.decode("utf-8", errors="replace")
        findings.extend(_scan_workflow_text(text, rel, require_sha=require_sha))

    sev_rank = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"], f["ruleId"]))

    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    score = max(0, min(100, 100 - errors * 20 - warnings * 5))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "F"
    manifest_payload = json.dumps({"tool": "ci-security-check", "engine": "ZeroCI-v1.2.1", "files": file_hashes, "findings": findings}, sort_keys=True)
    return {
        "tool": "ci-security-check",
        "engine": "ZeroCI-v1.2.1-aligned",
        "filesScanned": len(files),
        "ciSecurityScore": score,
        "grade": grade,
        "errors": errors,
        "warnings": warnings,
        "findings": findings,
        "manifestSha256": hashlib.sha256(manifest_payload.encode("utf-8")).hexdigest(),
    }
