"""Zero-egress local SBOM / lockfile parser & EU CRA Art. 14 scanner (pure Python stdlib).

Security & privacy contract:
1. Parses CycloneDX (1.4-1.6), SPDX (2.2/2.3/3.0), and 10 native lockfile formats
   exclusively on the local runner.
2. Strips private/internal/workspace/file/ssh/private-registry packages before ANY
   outbound HTTP call (api.osv.dev/v1/querybatch or Liebreich attestation API).
3. Fails closed if a serialized CRA attestation request reaches >= 32 KiB
   (`PayloadTooLargeError`) or contains any redacted private package identifier
   (`PrivatePackageLeakError`).
4. Honest ENISA SRP contract (EU § 5 UWG safe): explicitly documents that ENISA's
   Single Reporting Platform provides NO machine-to-machine submission API as of
   December 2026 and requires manual EU Login + MFA entry.
"""

from __future__ import annotations

import html as html_lib
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

MAX_CRA_PAYLOAD_BYTES = 32 * 1024  # Strictly < 32 KiB (32,768 bytes)
MAX_FILE_BYTES = 16 * 1024 * 1024
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_PREFIX = "https://api.osv.dev/v1/vulns/"
OSV_BATCH_SIZE = 1000
MAX_OSV_DETAIL_LOOKUPS = 50
CRA_USER_AGENT = "Liebreich-CRA-Gate/2.0 (+https://liebreichsoftware.com)"

ENISA_SRP_PORTAL_URL = "https://portal.cra-srp.enisa.europa.eu"
ENISA_SRP_DISCLAIMER = (
    "ENISA's Single Reporting Platform (SRP) provides NO machine-to-machine submission API "
    "as of December 2026. EU Login + MFA and manual form entry by an Assigned Representative "
    "are required. This dossier is a 1:1 copy-paste preparation pack and does NOT auto-submit to ENISA."
)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https://[^\s)>'\"]+")
UNSAFE_XML_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)

DEFAULT_PRIVATE_PREFIXES = (
    "@internal/",
    "@private/",
    "@local/",
    "internal-",
    "private-",
)

PUBLIC_REGISTRY_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "static.crates.io",
        "proxy.golang.org",
        "sum.golang.org",
        "repo.maven.apache.org",
        "repo1.maven.org",
        "packagist.org",
        "codeload.github.com",
        "github.com",
    }
)

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        "vendor",
    }
)

LOCKFILE_NAMES = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "pom.xml",
)

ANNEX_IV_KEYS = (
    "general_description",
    "design_architecture",
    "monitoring_oversight",
    "data_governance",
    "risk_management_log",
    "conformity_assessment",
)


class PayloadTooLargeError(ValueError):
    """Raised when an outbound CRA payload exceeds the strict < 32 KiB bound."""


class PrivatePackageLeakError(ValueError):
    """Raised when a redacted private package identifier would leave the runner."""


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_prefixes(extra: list[str] | tuple[str, ...] | None = None) -> tuple[str, ...]:
    merged: list[str] = list(DEFAULT_PRIVATE_PREFIXES)
    for item in extra or ():
        clean = str(item).strip().lower()
        if clean and clean not in merged:
            merged.append(clean)
    return tuple(merged)


def _is_non_public_registry_url(url_or_spec: str | None) -> bool:
    if not url_or_spec:
        return False
    raw = str(url_or_spec).strip()
    low = raw.lower()
    if low.startswith(("file:", "link:", "workspace:", "git+ssh:", "ssh://", "path:", "./", "../")):
        return True
    if "://" not in raw:
        return False
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    if host in PUBLIC_REGISTRY_HOSTS or host.endswith((".npmjs.org", ".pypi.org", ".pythonhosted.org")):
        return False
    if host == "localhost" or host.endswith((".local", ".internal", ".corp", ".lan", ".home")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    except ValueError:
        pass
    # Any unknown custom registry URL is treated as private (fail-closed zero-egress).
    return True


def is_private_package(
    name: str,
    version: str = "",
    *,
    resolved: str | None = None,
    private_prefixes: tuple[str, ...] = DEFAULT_PRIVATE_PREFIXES,
    explicit_private_names: set[str] | None = None,
    metadata_private: bool = False,
) -> bool:
    """Return True when a dependency must NEVER leave the local GitHub runner."""
    if metadata_private:
        return True
    clean_name = name.strip().lower()
    if not clean_name:
        return True
    if explicit_private_names and clean_name in explicit_private_names:
        return True
    for prefix in private_prefixes:
        if prefix and clean_name.startswith(prefix):
            return True
    if _is_non_public_registry_url(version) or _is_non_public_registry_url(resolved):
        return True
    return False


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a canonical Package URL (PURL) for public OSS packages."""
    eco = ecosystem.strip().lower()
    clean_name = name.strip()
    clean_ver = version.strip().lstrip("v") if eco == "golang" else version.strip()
    if eco == "npm" and clean_name.startswith("@") and "/" in clean_name:
        scope, pkg = clean_name.split("/", 1)
        encoded_name = f"{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(pkg, safe='')}"
    elif eco in {"golang", "maven"}:
        encoded_name = clean_name
    elif eco == "composer" and "/" in clean_name:
        vendor, pkg = clean_name.split("/", 1)
        encoded_name = f"{urllib.parse.quote(vendor, safe='')}/{urllib.parse.quote(pkg, safe='')}"
    else:
        encoded_name = urllib.parse.quote(clean_name, safe="@._-")
    if clean_ver:
        return f"pkg:{eco}/{encoded_name}@{urllib.parse.quote(clean_ver, safe='._+-')}"
    return f"pkg:{eco}/{encoded_name}"


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal pure-stdlib YAML subset parser (flat keys, inline/block lists, nested 1-level dicts)."""
    result: dict[str, Any] = {}
    lines = text.splitlines()
    current_key: str | None = None
    current_dict_key: str | None = None

    def _scalar(val: str) -> Any:
        s = val.strip()
        if not s:
            return ""
        if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
            if len(s) >= 2:
                return s[1:-1]
        low = s.lower()
        if low in {"true", "yes"}:
            return True
        if low in {"false", "no"}:
            return False
        if low in {"null", "none", "~"}:
            return None
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if not inner:
                return []
            return [_scalar(part) for part in inner.split(",") if part.strip()]
        if re.fullmatch(r"-?\d+", s):
            return int(s)
        return s

    for raw_line in lines:
        stripped_comment = raw_line.split(" #", 1)[0] if " #" in raw_line else raw_line
        if raw_line.lstrip().startswith("#") or not stripped_comment.strip():
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        content = stripped_comment.strip()
        if indent == 0:
            current_dict_key = None
            if ":" not in content:
                continue
            key, rest = content.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if not rest:
                result[key] = None
                current_key = key
            else:
                result[key] = _scalar(rest)
                current_key = None
        elif current_key is not None:
            if content.startswith("- "):
                item_val = _scalar(content[2:])
                if current_dict_key is not None and isinstance(result.get(current_key), dict):
                    bucket = result[current_key].setdefault(current_dict_key, [])
                    if isinstance(bucket, list):
                        bucket.append(item_val)
                else:
                    if result.get(current_key) is None:
                        result[current_key] = []
                    if isinstance(result[current_key], list):
                        result[current_key].append(item_val)
            elif ":" in content:
                sub_k, sub_v = content.split(":", 1)
                sub_k = sub_k.strip()
                sub_v = sub_v.strip()
                if not isinstance(result.get(current_key), dict):
                    result[current_key] = {}
                if not sub_v:
                    result[current_key][sub_k] = []
                    current_dict_key = sub_k
                else:
                    result[current_key][sub_k] = _scalar(sub_v)
                    current_dict_key = None
    return result


def _discover_explicit_private_names(repo_root: Path) -> set[str]:
    names: set[str] = set()
    pkg_json = repo_root / "package.json"
    if pkg_json.is_file() and pkg_json.stat().st_size <= 1_048_576:
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("private") is True:
                name = str(data.get("name") or "").strip().lower()
                if name:
                    names.add(name)
        except Exception:
            pass
    return names


def _read_text_bounded(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise PayloadTooLargeError(f"Input file exceeds {MAX_FILE_BYTES} bytes: {path.name}")
    return path.read_text(encoding="utf-8", errors="replace")


def _extract_cdx_is_private(comp: dict[str, Any]) -> bool:
    if str(comp.get("scope") or "").strip().lower() == "excluded":
        return True
    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name") or "").strip().lower()
        pval = str(prop.get("value") or "").strip().lower()
        if pname in {"liebreich:visibility", "visibility"} and pval in {"private", "internal"}:
            return True
        if pname in {"internal", "private"} and pval in {"true", "1", "yes"}:
            return True
    return False


def _parse_cyclonedx(data: dict[str, Any], ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for comp in data.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        group = str(comp.get("group") or "").strip()
        full_name = f"{group}/{name}" if group and "/" not in name else name
        version = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        ext_url = None
        for ref in comp.get("externalReferences") or []:
            if isinstance(ref, dict) and str(ref.get("type") or "").lower() in {"distribution", "vcs"}:
                ext_url = str(ref.get("url") or "")
                if _is_non_public_registry_url(ext_url):
                    break
        if purl and not full_name:
            try:
                p = urllib.parse.urlparse(purl)
                full_name = urllib.parse.unquote(p.path.split("@", 1)[0]).strip("/")
            except Exception:
                pass
        meta_priv = _extract_cdx_is_private(comp)
        if is_private_package(
            full_name,
            version,
            resolved=ext_url,
            private_prefixes=ctx["prefixes"],
            explicit_private_names=ctx["explicit_private"],
            metadata_private=meta_priv,
        ):
            ctx["redacted"].add(full_name)
            continue
        if purl.startswith("pkg:"):
            out.append({"purl": purl, "name": full_name, "version": version, "ecosystem": purl[4:].split("/", 1)[0]})
        elif full_name and version:
            eco = "npm" if full_name.startswith("@") else "generic"
            out.append({"purl": build_purl(eco, full_name, version), "name": full_name, "version": version, "ecosystem": eco})
    return out


def _parse_spdx(data: dict[str, Any], ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    packages = data.get("packages") or data.get("@graph") or []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        if "@graph" in data and str(pkg.get("type") or "") not in {"software_Package", "Package"}:
            continue
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("versionInfo") or pkg.get("software_packageVersion") or "").strip()
        download_loc = str(pkg.get("downloadLocation") or pkg.get("software_downloadLocation") or "").strip()
        purl = str(pkg.get("software_packageUrl") or "").strip()
        if not purl:
            for ref in pkg.get("externalRefs") or []:
                if isinstance(ref, dict) and str(ref.get("referenceType") or "").lower() == "purl":
                    purl = str(ref.get("referenceLocator") or "").strip()
                    break
        if purl and not name:
            name = urllib.parse.unquote(purl.split("/", 1)[-1].split("@", 1)[0])
        if is_private_package(
            name,
            version,
            resolved=None if download_loc in {"", "NOASSERTION", "NONE"} else download_loc,
            private_prefixes=ctx["prefixes"],
            explicit_private_names=ctx["explicit_private"],
        ):
            if name:
                ctx["redacted"].add(name)
            continue
        if purl.startswith("pkg:"):
            out.append({"purl": purl, "name": name, "version": version, "ecosystem": purl[4:].split("/", 1)[0]})
    return out


def _parse_package_lock(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            name = str(info.get("name") or "").strip()
            if not name:
                marker = "node_modules/"
                idx = pkg_path.rfind(marker)
                name = pkg_path[idx + len(marker) :] if idx >= 0 else pkg_path
            version = str(info.get("version") or "").strip()
            resolved = str(info.get("resolved") or "").strip() or None
            is_link = bool(info.get("link"))
            if is_private_package(
                name,
                version,
                resolved=resolved,
                private_prefixes=ctx["prefixes"],
                explicit_private_names=ctx["explicit_private"],
                metadata_private=is_link,
            ):
                ctx["redacted"].add(name)
                continue
            if name and version:
                out.append({"purl": build_purl("npm", name, version), "name": name, "version": version, "ecosystem": "npm"})
        return out

    def _walk_deps(deps: dict[str, Any]) -> None:
        for dep_name, info in deps.items():
            if not isinstance(info, dict):
                continue
            ver = str(info.get("version") or "").strip()
            resolved = str(info.get("resolved") or "").strip() or None
            if is_private_package(
                dep_name,
                ver,
                resolved=resolved,
                private_prefixes=ctx["prefixes"],
                explicit_private_names=ctx["explicit_private"],
            ):
                ctx["redacted"].add(dep_name)
            elif ver:
                out.append({"purl": build_purl("npm", dep_name, ver), "name": dep_name, "version": ver, "ecosystem": "npm"})
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                _walk_deps(nested)

    if isinstance(data.get("dependencies"), dict):
        _walk_deps(data["dependencies"])
    return out


def _parse_pnpm_lock(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    in_packages = False
    for line in text.splitlines():
        if line.startswith("packages:"):
            in_packages = True
            continue
        if in_packages and line and not line.startswith(" "):
            in_packages = False
        if not in_packages:
            continue
        m = re.match(r"^\s{2}['\"]?/?([^'\"\s:(]+?)@([0-9][^'\"\s:(]*)['\"]?:", line)
        if not m:
            continue
        name, ver = m.group(1), m.group(2).split("(", 1)[0]
        if is_private_package(name, ver, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
            ctx["redacted"].add(name)
            continue
        out.append({"purl": build_purl("npm", name, ver), "name": name, "version": ver, "ecosystem": "npm"})
    return out


def _parse_yarn_lock(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    cur_name = ""
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if not line.startswith(" ") and line.endswith(":"):
            first = line.split(",", 1)[0].strip().strip('"').strip("'")
            at_idx = first.rfind("@")
            if at_idx > 0:
                cur_name = first[:at_idx]
        elif cur_name and line.strip().startswith("version "):
            ver = line.strip().split(None, 1)[1].strip().strip('"').strip("'")
            if is_private_package(cur_name, ver, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
                ctx["redacted"].add(cur_name)
            else:
                out.append({"purl": build_purl("npm", cur_name, ver), "name": cur_name, "version": ver, "ecosystem": "npm"})
            cur_name = ""
    return out


def _parse_requirements_txt(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if " @ " in line:
            name_part, url_part = line.split(" @ ", 1)
            name = name_part.split("[", 1)[0].strip()
            if _is_non_public_registry_url(url_part):
                ctx["redacted"].add(name)
                continue
        m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)", line)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        if is_private_package(name, ver, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
            ctx["redacted"].add(name)
            continue
        out.append({"purl": build_purl("pypi", name.lower(), ver), "name": name, "version": ver, "ecosystem": "pypi"})
    return out


def _parse_toml_lock(text: str, ecosystem: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    packages: list[dict[str, Any]] = []
    if tomllib is not None:
        data = tomllib.loads(text)
        raw_pkgs = data.get("package")
        if isinstance(raw_pkgs, list):
            packages = [p for p in raw_pkgs if isinstance(p, dict)]
    else:  # pragma: no cover
        cur: dict[str, Any] = {}
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                if cur:
                    packages.append(cur)
                cur = {}
            elif "=" in s:
                k, v = s.split("=", 1)
                cur[k.strip()] = v.strip().strip('"')
        if cur:
            packages.append(cur)

    for pkg in packages:
        name = str(pkg.get("name") or "").strip()
        ver = str(pkg.get("version") or "").strip()
        source = pkg.get("source")
        resolved: str | None = None
        if isinstance(source, dict):
            resolved = str(source.get("registry") or source.get("git") or source.get("directory") or source.get("editable") or "")
        elif isinstance(source, str):
            resolved = source
        if not name or not ver:
            continue
        if is_private_package(name, ver, resolved=resolved, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
            ctx["redacted"].add(name)
            continue
        out.append({"purl": build_purl(ecosystem, name, ver), "name": name, "version": ver, "ecosystem": ecosystem})
    return out


def _parse_go_sum(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod, ver = parts[0], parts[1]
        if ver.endswith("/go.mod"):
            continue
        key = (mod, ver)
        if key in seen:
            continue
        seen.add(key)
        if is_private_package(mod, ver, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
            ctx["redacted"].add(mod)
            continue
        out.append({"purl": build_purl("golang", mod, ver), "name": mod, "version": ver, "ecosystem": "golang"})
    return out


def _parse_composer_lock(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            ver = str(pkg.get("version") or "").strip().lstrip("v")
            dist = pkg.get("dist") if isinstance(pkg.get("dist"), dict) else {}
            resolved = str(dist.get("url") or "") or None
            if is_private_package(name, ver, resolved=resolved, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
                ctx["redacted"].add(name)
                continue
            if name and ver:
                out.append({"purl": build_purl("composer", name, ver), "name": name, "version": ver, "ecosystem": "composer"})
    return out


def _parse_pom_xml(text: str, ctx: dict[str, Any]) -> list[dict[str, str]]:
    if UNSAFE_XML_RE.search(text):
        raise ValueError("Refusing to parse pom.xml containing DOCTYPE/ENTITY declarations.")
    out: list[dict[str, str]] = []
    root = ET.fromstring(text)
    for elem in root.iter():
        if elem.tag.split("}")[-1] != "dependency":
            continue
        gid = aid = ver = ""
        for child in elem:
            tag = child.tag.split("}")[-1]
            if tag == "groupId":
                gid = (child.text or "").strip()
            elif tag == "artifactId":
                aid = (child.text or "").strip()
            elif tag == "version":
                ver = (child.text or "").strip()
        if not gid or not aid or not ver or ver.startswith("${"):
            continue
        full_name = f"{gid}:{aid}"
        if is_private_package(full_name, ver, private_prefixes=ctx["prefixes"], explicit_private_names=ctx["explicit_private"]):
            ctx["redacted"].add(full_name)
            continue
        out.append({"purl": build_purl("maven", f"{gid}/{aid}", ver), "name": full_name, "version": ver, "ecosystem": "maven"})
    return out


def _find_sbom_file(repo_root: Path, explicit_sbom: str = "") -> Path | None:
    if explicit_sbom:
        p = Path(explicit_sbom)
        if not p.is_absolute():
            p = repo_root / p
        return p if p.is_file() else None
    candidates = ("bom.json", "sbom.json")
    for name in candidates:
        p = repo_root / name
        if p.is_file():
            return p
    for pattern in ("*.cdx.json", "*.spdx.json"):
        matches = sorted(repo_root.glob(pattern))
        if matches:
            return matches[0]
    return None


def scan_local_dependencies(
    repo_root: Path | str,
    *,
    sbom_file: str = "",
    private_prefixes: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Parse local CycloneDX/SPDX SBOM or lockfiles and redact all private packages."""
    root = Path(repo_root).resolve()
    ctx: dict[str, Any] = {
        "prefixes": _normalize_prefixes(private_prefixes),
        "explicit_private": _discover_explicit_private_names(root),
        "redacted": set(),
    }

    components: list[dict[str, str]] = []
    source_kind = "none"
    source_files: list[str] = []
    has_formal_sbom = False
    has_pinned_lockfile = False

    chosen_sbom = _find_sbom_file(root, sbom_file)
    if chosen_sbom is not None:
        raw = json.loads(_read_text_bounded(chosen_sbom))
        if isinstance(raw, dict):
            source_files.append(chosen_sbom.name)
            if raw.get("bomFormat") == "CycloneDX":
                source_kind = "cyclonedx"
                has_formal_sbom = True
                components.extend(_parse_cyclonedx(raw, ctx))
            elif "spdxVersion" in raw or "@graph" in raw:
                source_kind = "spdx"
                has_formal_sbom = True
                components.extend(_parse_spdx(raw, ctx))

    # Also check lockfiles (and generate CycloneDX 1.5 when no formal SBOM exists).
    lock_parsers: dict[str, Callable[[str, dict[str, Any]], list[dict[str, str]]]] = {
        "package-lock.json": _parse_package_lock,
        "pnpm-lock.yaml": _parse_pnpm_lock,
        "yarn.lock": _parse_yarn_lock,
        "requirements.txt": _parse_requirements_txt,
        "poetry.lock": lambda t, c: _parse_toml_lock(t, "pypi", c),
        "uv.lock": lambda t, c: _parse_toml_lock(t, "pypi", c),
        "Cargo.lock": lambda t, c: _parse_toml_lock(t, "cargo", c),
        "go.sum": _parse_go_sum,
        "composer.lock": _parse_composer_lock,
        "pom.xml": _parse_pom_xml,
    }
    for fname in LOCKFILE_NAMES:
        lf = root / fname
        if not lf.is_file():
            continue
        has_pinned_lockfile = True
        if has_formal_sbom:
            # Don't double-parse if formal SBOM was explicitly supplied; still record lockfile hygiene.
            source_files.append(fname)
            continue
        text = _read_text_bounded(lf)
        parsed = lock_parsers[fname](text, ctx)
        if parsed or fname not in source_files:
            source_files.append(fname)
        components.extend(parsed)
        if source_kind == "none":
            source_kind = "lockfile"

    # Deduplicate by PURL preserving order.
    deduped: list[dict[str, str]] = []
    seen_purls: set[str] = set()
    for comp in components:
        purl = comp["purl"]
        if purl not in seen_purls:
            seen_purls.add(purl)
            deduped.append(comp)

    return {
        "sourceKind": source_kind,
        "sourceFiles": source_files,
        "hasFormalSbom": has_formal_sbom,
        "hasPinnedLockfile": has_pinned_lockfile,
        "components": deduped,
        "publicPurls": [c["purl"] for c in deduped],
        "redactedPrivateCount": len(ctx["redacted"]),
        "redactedPrivateNames": sorted(ctx["redacted"]),
    }


def build_cyclonedx_sbom(
    components: list[dict[str, str]],
    *,
    product_name: str = "unknown-product",
) -> dict[str, Any]:
    """Emit a minimal valid CycloneDX 1.5 JSON SBOM (public OSS components only)."""
    cdx_components = []
    for comp in components:
        cdx_components.append(
            {
                "type": "library",
                "name": comp["name"],
                "version": comp["version"],
                "purl": comp["purl"],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _iso_utc(_now_utc()),
            "tools": [{"vendor": "Liebreich Software", "name": "eu-compliance-action", "version": "2.0.0"}],
            "component": {"type": "application", "name": product_name},
        },
        "components": cdx_components,
    }


def _default_http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 20.0,
) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/json",
        "User-Agent": CRA_USER_AGENT,
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv_batch(
    public_components: list[dict[str, str]],
    *,
    http_json: Callable[[str, str, dict[str, Any] | None], dict[str, Any]] | None = None,
    batch_size: int = OSV_BATCH_SIZE,
    max_detail_lookups: int = MAX_OSV_DETAIL_LOOKUPS,
) -> dict[str, Any]:
    """Query public OSS PURLs directly against free api.osv.dev/v1/querybatch."""
    caller = http_json or _default_http_json
    degraded: list[str] = []
    matched_cves: list[str] = []
    seen_cves: set[str] = set()
    affected_purls_by_cve: dict[str, list[str]] = {}
    unresolved_advs: list[tuple[str, str]] = []  # (advisory_id, purl)

    if not public_components:
        return {
            "matchedCves": [],
            "affectedPurlsByCve": {},
            "degradedSources": [],
            "queriedPurls": 0,
        }

    step = max(1, min(OSV_BATCH_SIZE, batch_size))
    for i in range(0, len(public_components), step):
        chunk = public_components[i : i + step]
        req_body = {"queries": [{"package": {"purl": c["purl"]}} for c in chunk]}
        try:
            resp = caller("POST", OSV_QUERYBATCH_URL, req_body)
        except Exception:
            if "osv.dev" not in degraded:
                degraded.append("osv.dev")
            continue
        results = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(results, list):
            if "osv.dev" not in degraded:
                degraded.append("osv.dev")
            continue
        for comp, entry in zip(chunk, results):
            if not isinstance(entry, dict):
                continue
            for vuln in entry.get("vulns") or []:
                if not isinstance(vuln, dict):
                    continue
                vid_raw = str(vuln.get("id") or "").strip()
                vid = vid_raw.upper()
                aliases = [str(a).strip().upper() for a in (vuln.get("aliases") or []) if isinstance(a, str)]
                cves = [cand for cand in ([vid] + aliases) if CVE_RE.match(cand)]
                if cves:
                    for cve in cves:
                        if cve not in seen_cves:
                            seen_cves.add(cve)
                            matched_cves.append(cve)
                        affected_purls_by_cve.setdefault(cve, [])
                        if comp["purl"] not in affected_purls_by_cve[cve]:
                            affected_purls_by_cve[cve].append(comp["purl"])
                elif vid_raw:
                    unresolved_advs.append((vid_raw, comp["purl"]))

    # Resolve GHSA/PYSEC/RUSTSEC aliases to canonical CVE IDs (bounded).
    resolved_cache: dict[str, list[str]] = {}
    lookups = 0
    for adv_id, purl in unresolved_advs:
        if adv_id not in resolved_cache:
            if lookups >= max_detail_lookups:
                continue
            lookups += 1
            try:
                detail = caller("GET", f"{OSV_VULN_URL_PREFIX}{urllib.parse.quote(adv_id, safe='')}", None)
                aliases = [str(a).strip().upper() for a in (detail.get("aliases") or []) if isinstance(a, str)]
                resolved_cache[adv_id] = [a for a in aliases if CVE_RE.match(a)]
            except Exception:
                resolved_cache[adv_id] = []
        for cve in resolved_cache[adv_id]:
            if cve not in seen_cves:
                seen_cves.add(cve)
                matched_cves.append(cve)
            affected_purls_by_cve.setdefault(cve, [])
            if purl not in affected_purls_by_cve[cve]:
                affected_purls_by_cve[cve].append(purl)

    return {
        "matchedCves": sorted(matched_cves),
        "affectedPurlsByCve": affected_purls_by_cve,
        "degradedSources": degraded,
        "queriedPurls": len(public_components),
    }


def inspect_cra_repo_hygiene(repo_root: Path | str, *, cra_manifest_path: str = "") -> dict[str, Any]:
    """Inspect SECURITY.md, security.txt, and .liebreich/cra-manifest.yaml locally."""
    root = Path(repo_root).resolve()
    sec_candidates = [root / "SECURITY.md", root / ".github" / "SECURITY.md", root / ".well-known" / "security.txt"]
    has_cvd = False
    cvd_contact = ""
    has_response_sla = False
    for cand in sec_candidates:
        if cand.is_file() and cand.stat().st_size <= 1_048_576:
            txt = cand.read_text(encoding="utf-8", errors="replace")
            em = EMAIL_RE.search(txt)
            ur = URL_RE.search(txt)
            if em or ur or "contact:" in txt.lower():
                has_cvd = True
                cvd_contact = em.group(0) if em else (ur.group(0) if ur else "")
                if re.search(r"\b(\d+\s*(h|hr|hours|d|days|business days)|sla|response)\b", txt, re.IGNORECASE):
                    has_response_sla = True
                break

    manifest_file = Path(cra_manifest_path) if cra_manifest_path else root / ".liebreich" / "cra-manifest.yaml"
    if not manifest_file.is_absolute():
        manifest_file = root / manifest_file
    manifest: dict[str, Any] = {}
    if manifest_file.is_file() and manifest_file.stat().st_size <= 262_144:
        manifest = parse_simple_yaml(manifest_file.read_text(encoding="utf-8", errors="replace"))

    support_end_raw = str(manifest.get("support_end_date") or "").strip()
    has_valid_support_end = False
    if support_end_raw:
        try:
            end_d = date.fromisoformat(support_end_raw[:10])
            has_valid_support_end = end_d >= _now_utc().date()
        except ValueError:
            has_valid_support_end = False

    update_signing = str(manifest.get("update_signing") or "").strip()
    private_prefixes = manifest.get("private_prefixes")
    if not isinstance(private_prefixes, list):
        private_prefixes = []

    return {
        "hasCvdPolicy": has_cvd,
        "cvdContact": cvd_contact,
        "hasResponseSla": has_response_sla,
        "hasCraManifest": bool(manifest),
        "hasSupportPeriodDeclared": has_valid_support_end,
        "supportEndDate": support_end_raw,
        "updateSigning": update_signing,
        "manufacturerName": str(manifest.get("manufacturer_name") or "").strip(),
        "contactEmail": str(manifest.get("contact_email") or cvd_contact).strip(),
        "productName": str(manifest.get("product_name") or root.name).strip(),
        "memberStates": manifest.get("member_states") if isinstance(manifest.get("member_states"), list) else [],
        "privatePrefixes": [str(x).strip() for x in private_prefixes if str(x).strip()],
    }


def _assert_no_private_leak(serialized_json: str, redacted_names: list[str]) -> None:
    if not redacted_names:
        return
    haystack_low = serialized_json.lower()
    for name in redacted_names:
        needle = name.strip().lower()
        if not needle:
            continue
        if len(needle) >= 4 and needle in haystack_low:
            raise PrivatePackageLeakError(f"Blocked outbound payload containing redacted private package: {name}")
        if f'"{needle}"' in haystack_low:
            raise PrivatePackageLeakError(f"Blocked outbound payload containing redacted private package: {name}")


def build_bounded_cra_payload(
    *,
    matched_cves: list[str],
    dep_scan: dict[str, Any],
    hygiene: dict[str, Any],
    repo_hash: str = "",
    critical_unpatched_count: int = 0,
    max_bytes: int = MAX_CRA_PAYLOAD_BYTES,
) -> dict[str, Any]:
    """Build the strictly bounded (< 32 KiB) zero-egress payload for /api/v1/cra-enisa-check."""
    clean_cves = sorted({c.strip().upper() for c in matched_cves if isinstance(c, str) and CVE_RE.match(c.strip())})
    payload: dict[str, Any] = {
        "schema": "liebreich-cra-enisa-request/v2",
        "matchedCves": clean_cves,
        "componentCount": int(len(dep_scan.get("components") or [])),
        "redactedPrivateCount": int(dep_scan.get("redactedPrivateCount") or 0),
        "hasFormalSbom": bool(dep_scan.get("hasFormalSbom")),
        "hasPinnedLockfile": bool(dep_scan.get("hasPinnedLockfile")),
        "hasCvdPolicy": bool(hygiene.get("hasCvdPolicy")),
        "hasSupportPeriodDeclared": bool(hygiene.get("hasSupportPeriodDeclared")),
        "hasUpdateSigning": bool(hygiene.get("updateSigning")),
        "criticalUnpatchedCount": max(0, int(critical_unpatched_count)),
        "productName": str(hygiene.get("productName") or "")[:120],
        "repoHash": repo_hash[:32] if repo_hash else "",
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) >= max_bytes:
        raise PayloadTooLargeError(
            f"CRA query payload is {len(raw)} bytes, must be strictly < {max_bytes} bytes (32 KiB)."
        )
    _assert_no_private_leak(raw.decode("utf-8"), list(dep_scan.get("redactedPrivateNames") or []))
    return payload


def build_enisa_srp_pack(
    *,
    active_exploits: list[dict[str, Any]],
    manufacturer_name: str,
    contact_email: str,
    product_name: str,
    affected_versions: str = "current-branch",
    member_states: list[str] | None = None,
    awareness_dt: datetime | None = None,
    proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate 1:1 ENISA SRP Art. 14 24h/72h/14d copy-paste dossier + OpenVEX/CSAF stubs."""
    aware = awareness_dt or _now_utc()
    aware_iso = _iso_utc(aware)
    euvd_ids = sorted({str(x.get("euvdId")) for x in active_exploits if x.get("euvdId")})
    cve_ids = sorted({str(x.get("cveId")).upper() for x in active_exploits if x.get("cveId")})
    kev_refs = sorted({str(x.get("cveId")).upper() for x in active_exploits if x.get("inCisaKev") and x.get("cveId")})
    affected_purls = sorted({p for x in active_exploits for p in (x.get("affectedPurls") or [])})

    vex_statements = [
        {
            "vulnerability": {"name": str(x.get("cveId") or "").upper()},
            "products": [{"@id": p} for p in (x.get("affectedPurls") or [f"pkg:generic/{product_name}"])],
            "status": "under_investigation",
            "status_notes": "Flagged by eu-compliance-action@v2 via live ENISA EUVD / CISA KEV active-exploitation check.",
        }
        for x in active_exploits
    ]

    csaf_vulns = [
        {
            "cve": str(x.get("cveId") or "").upper(),
            "notes": [{"category": "description", "text": str(x.get("summary") or "Actively exploited vulnerability flagged under EU CRA Art. 14.")}],
            "scores": ([{"cvss_v3": {"baseScore": x["cvssScore"]}}] if isinstance(x.get("cvssScore"), (int, float)) else []),
        }
        for x in active_exploits
    ]

    return {
        "schema": "liebreich-enisa-srp-pack/v2",
        "srpPortalUrl": ENISA_SRP_PORTAL_URL,
        "submissionApiAvailable": False,
        "manualPortalRequired": True,
        "disclaimer": ENISA_SRP_DISCLAIMER,
        "awarenessTimestampIso": aware_iso,
        "statutoryDeadlines": {
            "earlyWarning24hIso": _iso_utc(aware + timedelta(hours=24)),
            "fullNotification72hIso": _iso_utc(aware + timedelta(hours=72)),
            "finalReportAfterPatch14dRule": "14 calendar days after corrective or mitigating measure becomes available (EU CRA Art. 14(2)(c))",
        },
        "stage1_earlyWarning24h": {
            "manufacturerName": manufacturer_name or "REQUIRED_BEFORE_PORTAL_ENTRY",
            "contactEmail": contact_email or "REQUIRED_BEFORE_PORTAL_ENTRY",
            "productName": product_name or "REQUIRED_BEFORE_PORTAL_ENTRY",
            "affectedVersions": affected_versions,
            "memberStatesAvailable": member_states or ["EU/EEA (confirm exact Member States before submission)"],
            "notificationType": "ACTIVELY_EXPLOITED_VULNERABILITY",
            "euvdIds": euvd_ids,
            "cveIds": cve_ids,
            "cisaKevRefs": kev_refs,
        },
        "stage2_fullNotification72h_scaffold": {
            "affectedPurls": affected_purls,
            "sensitivityTLP": "TLP:AMBER",
            "openVexSkeleton": {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "@id": f"https://liebreichsoftware.com/vex/{uuid.uuid4()}",
                "author": manufacturer_name or "Manufacturer",
                "timestamp": aware_iso,
                "version": 1,
                "statements": vex_statements,
            },
            "csaf20Stub": {
                "document": {
                    "category": "csaf_vex",
                    "csaf_version": "2.0",
                    "title": f"EU CRA Art. 14 Draft Advisory — {product_name}",
                    "tracking": {
                        "id": f"CRA-{aware.strftime('%Y%m%d-%H%M%S')}",
                        "status": "draft",
                        "initial_release_date": aware_iso,
                        "current_release_date": aware_iso,
                        "revision_history": [{"number": "1", "date": aware_iso, "summary": "Initial CI/CD awareness draft"}],
                    },
                    "publisher": {"category": "vendor", "name": manufacturer_name or "Manufacturer", "namespace": ENISA_SRP_PORTAL_URL},
                },
                "vulnerabilities": csaf_vulns,
            },
        },
        "attestationProof": proof,
    }


def render_enisa_srp_dossier_html(pack: dict[str, Any]) -> str:
    """Render a print-ready A4 HTML/PDF ENISA SRP Art. 14 dossier (strictly HTML-escaped)."""
    esc = html_lib.escape
    s1 = pack.get("stage1_earlyWarning24h") or {}
    dl = pack.get("statutoryDeadlines") or {}
    proof = pack.get("attestationProof") if isinstance(pack.get("attestationProof"), dict) else None
    cves = ", ".join(s1.get("cveIds") or []) or "None"
    euvds = ", ".join(s1.get("euvdIds") or []) or "None"
    kevs = ", ".join(s1.get("cisaKevRefs") or []) or "None"
    states = ", ".join(s1.get("memberStatesAvailable") or []) or "—"

    proof_block = ""
    if proof:
        proof_block = (
            '<section class="box"><h2>Cryptographic Awareness Proof (Ed25519)</h2><dl>'
            f"<dt>Algorithm / Key ID</dt><dd><code>{esc(str(proof.get('alg') or 'Ed25519'))}</code> &middot; <code>{esc(str(proof.get('kid') or '—'))}</code></dd>"
            f"<dt>Payload SHA-256</dt><dd><code>{esc(str(proof.get('payloadSha256') or '—'))}</code></dd>"
            f"<dt>Issued At (UTC)</dt><dd>{esc(str(proof.get('issuedAtIso') or '—'))}</dd>"
            "</dl></section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EU CRA Art. 14 ENISA SRP 24h Dossier — {esc(str(s1.get('productName') or 'Product'))}</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111315; margin: 0; padding: 20px; font-size: 12.5px; line-height: 1.45; }}
  header {{ border-bottom: 2px solid #b42318; padding-bottom: 10px; margin-bottom: 16px; }}
  h1 {{ margin: 4px 0; font-size: 19px; }}
  h2 {{ margin: 0 0 8px; font-size: 14px; border-bottom: 1px solid #d0d5dd; padding-bottom: 4px; }}
  .notice {{ background: #fef7e0; border: 1px solid #f5c26b; padding: 10px 12px; border-radius: 6px; margin-bottom: 14px; }}
  .box {{ border: 1px solid #d0d5dd; border-radius: 6px; padding: 12px 14px; margin-bottom: 12px; break-inside: avoid; }}
  dl {{ display: grid; grid-template-columns: 210px 1fr; gap: 5px 12px; margin: 0; }}
  dt {{ font-weight: 600; color: #475467; }}
  dd {{ margin: 0; word-break: break-word; }}
  code {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 11px; background: #f2f4f7; padding: 1px 4px; border-radius: 3px; }}
  @media print {{ body {{ padding: 0; }} }}
</style>
</head>
<body>
  <header>
    <div><strong>EU Cyber Resilience Act — Article 14 Early Warning Preparation Pack</strong></div>
    <h1>{esc(str(s1.get('productName') or 'Product'))} — {esc(str(s1.get('notificationType') or 'ACTIVELY_EXPLOITED_VULNERABILITY'))}</h1>
  </header>
  <div class="notice"><strong>Important Honesty Notice:</strong> {esc(str(pack.get('disclaimer') or ENISA_SRP_DISCLAIMER))}<br>Portal URL: <code>{esc(str(pack.get('srpPortalUrl') or ENISA_SRP_PORTAL_URL))}</code></div>
  <section class="box">
    <h2>Statutory Countdown Clock (UTC)</h2>
    <dl>
      <dt>Awareness Timestamp</dt><dd><code>{esc(str(pack.get('awarenessTimestampIso') or '—'))}</code></dd>
      <dt>Stage 1 Early Warning (24h)</dt><dd><code>{esc(str(dl.get('earlyWarning24hIso') or '—'))}</code></dd>
      <dt>Stage 2 Full Notification (72h)</dt><dd><code>{esc(str(dl.get('fullNotification72hIso') or '—'))}</code></dd>
      <dt>Stage 3 Final Report (14d)</dt><dd>{esc(str(dl.get('finalReportAfterPatch14dRule') or '—'))}</dd>
    </dl>
  </section>
  <section class="box">
    <h2>Stage 1 — Copy-Paste Fields for ENISA SRP</h2>
    <dl>
      <dt>Manufacturer Name</dt><dd>{esc(str(s1.get('manufacturerName') or '—'))}</dd>
      <dt>Single Contact Point</dt><dd>{esc(str(s1.get('contactEmail') or '—'))}</dd>
      <dt>Product / Versions</dt><dd>{esc(str(s1.get('productName') or '—'))} ({esc(str(s1.get('affectedVersions') or '—'))})</dd>
      <dt>EU Member States</dt><dd>{esc(states)}</dd>
      <dt>CVE IDs</dt><dd><code>{esc(cves)}</code></dd>
      <dt>ENISA EUVD IDs</dt><dd><code>{esc(euvds)}</code></dd>
      <dt>CISA KEV Matches</dt><dd><code>{esc(kevs)}</code></dd>
    </dl>
  </section>
  {proof_block}
  <footer>Prepared locally by Liebreich eu-compliance-action@v2 (zero source-code egress). Technical preparation only — not legal advice.</footer>
</body>
</html>
"""


def compute_local_cra_score(
    *,
    active_exploits_count: int,
    has_formal_sbom: bool,
    has_pinned_lockfile: bool,
    has_cvd_policy: bool,
    has_support_period: bool,
    has_update_signing: bool,
    critical_unpatched_count: int = 0,
) -> dict[str, Any]:
    """Deterministic 0-100 EU CRA readiness score (zero LLM hallucinations)."""
    exploit_pts = 35 if active_exploits_count == 0 else 0
    sbom_pts = 20 if has_formal_sbom else (10 if has_pinned_lockfile else 0)
    cvd_pts = 15 if has_cvd_policy else 0
    support_pts = (10 if has_support_period else 0) + (5 if has_update_signing else 0)
    hygiene_pts = (10 if has_pinned_lockfile else 0) + (5 if critical_unpatched_count == 0 else 0)
    total = exploit_pts + sbom_pts + cvd_pts + support_pts + hygiene_pts
    status = "ARTICLE_14_IMMEDIATE_24H" if active_exploits_count > 0 else "CLEAR"
    grade = "F" if active_exploits_count > 0 else ("A+" if total >= 95 else "A" if total >= 85 else "B" if total >= 70 else "C" if total >= 50 else "D")
    return {
        "craScore": total,
        "grade": grade,
        "status": status,
        "breakdown": {
            "activeExploitFree": exploit_pts,
            "sbom": sbom_pts,
            "cvdPolicy": cvd_pts,
            "supportAndSigning": support_pts,
            "supplyChainHygiene": hygiene_pts,
        },
    }
