"""Zero-egress local EU AI Act Art. 50 & Annex III/IV model/prompt drift scanner (pure stdlib).

Covers:
- Art. 50 transparency (in force since 2026-08-02; grace ended 2026-12-02)
- Annex III high-risk classification & Annex IV technical documentation (2027-12-02 per Reg. (EU) 2026/1744)
- Floating/unpinned model alias detection (e.g., gpt-4o, *-latest, :latest)
- Deterministic SHA-256 prompt-registry hashing & drift detection against a lock file
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from cra_scanner import ANNEX_IV_KEYS, parse_simple_yaml

AI_SDK_PACKAGES = frozenset(
    {
        "openai",
        "anthropic",
        "google-genai",
        "@google/genai",
        "langchain",
        "langchain-core",
        "llamaindex",
        "llama-index",
        "transformers",
        "torch",
        "vllm",
        "mistralai",
        "cohere",
        "boto3",
        "google-cloud-aiplatform",
        "litellm",
        "haystack-ai",
    }
)

FLOATING_MODEL_ALIASES = frozenset(
    {
        "gpt-4",
        "gpt-4o",
        "gpt-4o-mini",
        "gpt-4-turbo",
        "gpt-5",
        "o1",
        "o3",
        "o3-mini",
        "gemini-pro",
        "gemini-flash",
        "gemini-1.5-pro",
        "gemini-2.0-flash",
        "claude-3-opus",
        "claude-3-sonnet",
        "claude-3-5-sonnet",
        "claude-sonnet-4",
    }
)

PINNED_SUFFIX_RE = re.compile(r"(-20\d{2}-?\d{2}-?\d{2}|-\d{8}|-\d{3}|@sha256:[0-9a-f]{12,}|:\d+\.\d+)$", re.IGNORECASE)
VALID_RISK_CLASSES = frozenset({"minimal", "limited_art50", "high_risk_annex_iii"})
HIGH_RISK_DOMAINS = frozenset({"hr", "recruitment", "credit", "scoring", "biometric", "critical_infra", "education", "medical", "safety"})


def detect_ai_sdks(components: list[dict[str, str]]) -> list[str]:
    """Detect AI/LLM SDK dependencies from parsed local SBOM/lockfile components."""
    found: set[str] = set()
    for comp in components:
        name = str(comp.get("name") or "").strip().lower()
        base = name.split("/", 1)[-1] if name.startswith("@") and name not in AI_SDK_PACKAGES else name
        if name in AI_SDK_PACKAGES:
            found.add(name)
        elif base in AI_SDK_PACKAGES:
            found.add(name)
    return sorted(found)


def is_floating_model_id(model_id: str) -> bool:
    """Return True if a declared model identifier is unpinned/floating."""
    clean = str(model_id).strip().lower()
    if not clean:
        return True
    if clean.endswith(("-latest", ":latest", "-preview", ":preview")):
        return True
    if clean in FLOATING_MODEL_ALIASES:
        return True
    if PINNED_SUFFIX_RE.search(clean):
        return False
    # Model IDs without explicit date/snapshot/digest pin are treated as unpinned.
    return bool(re.match(r"^(gpt|claude|gemini|mistral|llama|command)", clean))


def _resolve_safe_prompt_files(repo_root: Path, globs: list[str]) -> list[Path]:
    root = repo_root.resolve()
    files: dict[str, Path] = {}
    for pattern in globs:
        pat = str(pattern).strip()
        if not pat or ".." in Path(pat).parts or pat.startswith("/"):
            continue
        for match in sorted(root.glob(pat)):
            if not match.is_file() or match.is_symlink():
                continue
            resolved = match.resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                continue
            files[resolved.relative_to(root).as_posix()] = resolved
    return [files[k] for k in sorted(files)]


def compute_prompt_hashes(repo_root: Path, prompt_globs: list[str] | None = None) -> dict[str, str]:
    """Compute deterministic SHA-256 digests of tracked system prompt files."""
    patterns = prompt_globs or ["prompts/*.md", "prompts/*.txt", "prompts/*.yaml"]
    hashes: dict[str, str] = {}
    for path in _resolve_safe_prompt_files(repo_root, patterns):
        rel = path.resolve().relative_to(repo_root.resolve()).as_posix()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        hashes[rel] = digest
    return hashes


def scan_ai_act_compliance(
    repo_root: Path | str,
    *,
    components: list[dict[str, str]] | None = None,
    ai_manifest_path: str = "",
    prompt_lock_path: str = ".liebreich/prompt-hashes.lock.json",
) -> dict[str, Any]:
    """Run deterministic local EU AI Act Art. 50 / Annex III-IV & prompt SHA-256 drift audit."""
    root = Path(repo_root).resolve()
    sdks = detect_ai_sdks(components or [])

    manifest_file = Path(ai_manifest_path) if ai_manifest_path else root / ".liebreich" / "ai-system-manifest.yaml"
    if not manifest_file.is_absolute():
        manifest_file = root / manifest_file
    manifest: dict[str, Any] = {}
    has_manifest = manifest_file.is_file() and manifest_file.stat().st_size <= 262_144
    if has_manifest:
        manifest = parse_simple_yaml(manifest_file.read_text(encoding="utf-8", errors="replace"))

    findings: list[dict[str, str]] = []
    score = 100

    ai_in_scope = bool(sdks) or has_manifest
    if not ai_in_scope:
        return {
            "tool": "ai-act-check",
            "aiFootprintDetected": False,
            "detectedSdks": [],
            "hasManifest": False,
            "aiActScore": 100,
            "grade": "N/A",
            "findings": [],
            "promptHashes": {},
            "promptDrift": {"baselineFound": False, "changed": [], "added": [], "removed": []},
            "regulatoryAnchors": {
                "art50TransparencyInForce": "2026-08-02 (grace ended 2026-12-02)",
                "annexIiiAndIvEnforcement": "2027-12-02 (Reg. (EU) 2026/1744)",
            },
        }

    # 1) Art. 50 Transparency (LIVE NOW)
    art50_val = manifest.get("art50_transparency")
    if isinstance(art50_val, dict):
        marking_ok = bool(art50_val.get("ai_output_marking"))
    else:
        marking_ok = bool(manifest.get("ai_output_marking"))
    if not marking_ok:
        score -= 30
        findings.append(
            {
                "ruleId": "AI_ACT_ART50_MISSING",
                "severity": "CRITICAL",
                "article": "Art. 50 (in force since 2026-08-02)",
                "message": "AI footprint detected without declared ai_output_marking (C2PA / machine-readable label / user disclosure).",
            }
        )

    # 2) Annex III risk classification
    risk_class = str(manifest.get("risk_class") or "").strip().lower()
    domain_tag = str(manifest.get("domain") or "").strip().lower()
    if risk_class not in VALID_RISK_CLASSES:
        score -= 15
        findings.append(
            {
                "ruleId": "AI_ACT_RISK_CLASS_MISSING",
                "severity": "HIGH",
                "article": "Annex III (Reg. (EU) 2026/1744 — 2027-12-02)",
                "message": "Missing or invalid risk_class (expected: minimal | limited_art50 | high_risk_annex_iii).",
            }
        )
    elif domain_tag in HIGH_RISK_DOMAINS and risk_class != "high_risk_annex_iii":
        score -= 20
        findings.append(
            {
                "ruleId": "AI_ACT_ANNEX_III_MISMATCH",
                "severity": "CRITICAL",
                "article": "Annex III (2027-12-02)",
                "message": f"Domain '{domain_tag}' requires risk_class: high_risk_annex_iii.",
            }
        )

    # 3) Model version pinning (Annex IV reproducibility)
    raw_models = manifest.get("models")
    models: list[str] = []
    if isinstance(raw_models, list):
        models = [str(m).strip() for m in raw_models if str(m).strip()]
    elif isinstance(manifest.get("model"), str) and manifest["model"].strip():
        models = [manifest["model"].strip()]
    unpinned = [m for m in models if is_floating_model_id(m)]
    if unpinned:
        score -= 20
        findings.append(
            {
                "ruleId": "AI_ACT_MODEL_UNPINNED",
                "severity": "HIGH",
                "article": "Annex IV §2 (Version Reproducibility)",
                "message": f"Unpinned floating model alias(es) detected: {', '.join(unpinned)}.",
            }
        )

    # 4) Prompt SHA-256 registry & drift check
    prompt_globs = manifest.get("prompt_globs")
    if not isinstance(prompt_globs, list):
        prompt_globs = None
    prompt_hashes = compute_prompt_hashes(root, [str(g) for g in prompt_globs] if prompt_globs else None)
    lock_file = Path(prompt_lock_path)
    if not lock_file.is_absolute():
        lock_file = root / lock_file
    changed: list[str] = []
    added: list[str] = []
    removed: list[str] = []
    baseline_found = False
    if lock_file.is_file():
        baseline_found = True
        try:
            lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
            expected = lock_data.get("promptHashes") if isinstance(lock_data, dict) else None
            if isinstance(expected, dict):
                for k, v in prompt_hashes.items():
                    if k not in expected:
                        added.append(k)
                    elif expected[k] != v:
                        changed.append(k)
                for k in expected:
                    if k not in prompt_hashes:
                        removed.append(k)
        except Exception:
            changed.append("<corrupt-lock-file>")
        if changed or removed:
            score -= 15
            findings.append(
                {
                    "ruleId": "AI_ACT_PROMPT_DRIFT",
                    "severity": "HIGH",
                    "article": "Annex IV (Change Control & Audit Trail)",
                    "message": f"Prompt SHA-256 drift detected (changed={changed}, removed={removed}).",
                }
            )

    # 5) Annex IV completeness
    annex_iv = manifest.get("annex_iv")
    present_sections = []
    if isinstance(annex_iv, dict):
        present_sections = [k for k in ANNEX_IV_KEYS if bool(annex_iv.get(k))]
    missing_sections = [k for k in ANNEX_IV_KEYS if k not in present_sections]
    if risk_class == "high_risk_annex_iii" and missing_sections:
        score -= min(20, 4 * len(missing_sections))
        findings.append(
            {
                "ruleId": "AI_ACT_ANNEX_IV_INCOMPLETE",
                "severity": "HIGH",
                "article": "Annex IV (Technical Documentation)",
                "message": f"Missing Annex IV section(s): {', '.join(missing_sections)}.",
            }
        )

    score = max(0, min(100, score))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "F"
    return {
        "tool": "ai-act-check",
        "aiFootprintDetected": True,
        "detectedSdks": sdks,
        "hasManifest": has_manifest,
        "riskClass": risk_class or "undeclared",
        "unpinnedModels": unpinned,
        "aiActScore": score,
        "grade": grade,
        "findings": findings,
        "promptHashes": prompt_hashes,
        "promptDrift": {
            "baselineFound": baseline_found,
            "changed": sorted(changed),
            "added": sorted(added),
            "removed": sorted(removed),
        },
        "annexIvMissingSections": missing_sections if risk_class == "high_risk_annex_iii" else [],
        "regulatoryAnchors": {
            "art50TransparencyInForce": "2026-08-02 (grace ended 2026-12-02)",
            "annexIiiAndIvEnforcement": "2027-12-02 (Reg. (EU) 2026/1744)",
        },
    }
