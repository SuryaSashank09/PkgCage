"""Lockfile parsers for package-lock.json (v2/v3) and pinned requirements.txt.

Implements FR-1, FR-5, FR-7, VR-1..VR-5, EC-1..EC-6.
"""

from __future__ import annotations

import json
import re
from collections import deque
from typing import Any
from urllib.parse import urlparse

from .config import MAX_DEPENDENCIES, MAX_LOCKFILE_BYTES
from .validation import (
    ValidationError,
    normalize_pypi_name,
    strip_control_chars,
    validate_package_name,
    validate_version,
)

# Strictly anchored pinned requirement spec (VR-3)
_REQ_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?)\s*==\s*([A-Za-z0-9.!+_-]+)\Z")
_HASH_RE = re.compile(r"--hash=(sha256|sha512):([A-Fa-f0-9]+)")
_NPM_PUBLIC_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}


def _is_unsupported_npm_resolved(resolved: str | None) -> bool:
    if not resolved:
        return False
    low = resolved.strip().lower()
    if low.startswith(("file:", "git+", "git://", "github:", "gitlab:", "bitbucket:", "./", "../", "/")):
        return True
    parsed = urlparse(low)
    if parsed.scheme in ("http", "https"):
        host = (parsed.hostname or "").lower()
        return bool(host) and host not in _NPM_PUBLIC_HOSTS and not host.endswith(".npmjs.org")
    return False


def _detect_and_parse_npm(filename: str, content: str) -> tuple[str, dict[str, Any] | None]:
    stripped = content.lstrip("\ufeff").lstrip()
    lower = (filename or "").lower()
    if lower.endswith("composer.lock"):
        try:
            data = json.loads(content.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON in {filename}: {exc.msg} (line {exc.lineno}).", line=exc.lineno) from exc
        if not isinstance(data, dict):
            raise ValidationError(f"Lockfile {filename} must contain a JSON object.")
        return "composer.lock", data
    if lower.endswith("cargo.lock") or re.search(r"^\[\[package\]\]", stripped, re.MULTILINE):
        return "Cargo.lock", None
    if lower.endswith("go.sum") or re.match(r"^[a-z0-9.\-/_]+\s+v[0-9]+\.[0-9]+", stripped):
        return "go.sum", None
    if lower.endswith("gemfile.lock") or ("GEM\n" in stripped and "specs:" in stripped):
        return "Gemfile.lock", None
    if lower.endswith("pom.xml") or stripped.startswith("<project"):
        return "pom.xml", None
    if lower.endswith(".json") or stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(content.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON in {filename}: {exc.msg} (line {exc.lineno}).", line=exc.lineno) from exc
        if not isinstance(data, dict):
            raise ValidationError(f"Lockfile {filename} must contain a JSON object.")
        lv = data.get("lockfileVersion")
        if lv == 2:
            return "package-lock.json v2", data
        if lv == 3:
            return "package-lock.json v3", data
        raise ValidationError(
            f"Unsupported lockfileVersion {lv!r} in {filename}. PkgCage accepts package-lock.json versions 2 and 3 (FR-1)."
        )
    return "requirements.txt", None


def parse_lockfile(filename: str, content: str, *, allow_fixture_meta: bool = False) -> dict[str, Any]:
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_LOCKFILE_BYTES:
        raise ValidationError(f"Lockfile exceeds 20 MB limit (VR-1): {filename}")

    clean = content.lstrip("\ufeff")
    fmt, json_data = _detect_and_parse_npm(filename, content)
    if fmt == "composer.lock" and json_data is not None:
        return _parse_composer_lock(filename, json_data)
    if fmt == "Cargo.lock":
        return _parse_cargo_lock(filename, clean)
    if fmt == "go.sum":
        return _parse_go_sum(filename, clean)
    if fmt == "Gemfile.lock":
        return _parse_gemfile_lock(filename, clean)
    if fmt == "pom.xml":
        return _parse_pom_xml(filename, clean)
    if json_data is not None:
        return _parse_npm_lock(filename, fmt, json_data, allow_fixture_meta=allow_fixture_meta)
    return _parse_requirements_txt(filename, clean, allow_fixture_meta=allow_fixture_meta)


def _node_path_to_name(path: str) -> str:
    marker = "node_modules/"
    idx = path.rfind(marker)
    return path[idx + len(marker):] if idx >= 0 else path


def _parse_npm_lock(filename: str, fmt: str, data: dict[str, Any], *, allow_fixture_meta: bool = False) -> dict[str, Any]:
    project_name = strip_control_chars(str(data.get("name") or "project"), single_line=True)
    if project_name == "unknown":
        project_name = "project-root"
    project_version = strip_control_chars(str(data.get("version") or "1.0.0"), single_line=True)
    packages_map = data.get("packages")
    if packages_map is None:
        packages_map = {}
    if not isinstance(packages_map, dict):
        raise ValidationError(f"Field 'packages' in {filename} must be a JSON object.", field="packages")

    root_entry = packages_map.get("") if isinstance(packages_map.get(""), dict) else {}
    direct_names = (
        set((root_entry.get("dependencies") or {}).keys())
        | set((root_entry.get("devDependencies") or {}).keys())
        | set((root_entry.get("optionalDependencies") or {}).keys())
        | set((root_entry.get("peerDependencies") or {}).keys())
    )

    pkgs: dict[str, dict[str, Any]] = {}
    path_to_id: dict[str, str] = {}
    install_paths_by_id: dict[str, list[str]] = {}
    tuple_to_id: dict[tuple[str, str, str], str] = {}
    dep_specs: dict[str, tuple[str, list[str]]] = {}

    for key, info in packages_map.items():
        if key == "" or not isinstance(info, dict):
            continue
        name = info.get("name") or _node_path_to_name(key)
        is_link = bool(info.get("link"))
        resolved = str(info.get("resolved") or "").strip()

        if is_link:
            version = str(info.get("version") or "workspace-link").strip()
            validate_package_name("npm", name)
            pkg_id = f"npm:{name}@link-{len(pkgs)}"
            pkgs[pkg_id] = {
                "id": pkg_id,
                "ecosystem": "npm",
                "name": name,
                "normalized_name": name.lower(),
                "version": version,
                "source": strip_control_chars(resolved or "workspace-link", single_line=True),
                "integrity": None,
                "description": strip_control_chars(str(info.get("description") or "Local workspace link (VR-4)"), single_line=True),
                "direct": name in direct_names and key.count("node_modules/") == 1,
                "parents": [],
                "paths": [],
                "analysis_status": "incomplete",
                "incomplete_reason": "VR-4: Local symlink/workspace dependency is not supported in the MVP.",
                "has_install_script": False,
                "os": None,
                "raw_meta": {},
            }
            path_to_id[key] = pkg_id
            if len(pkgs) > MAX_DEPENDENCIES:
                raise ValidationError(f"Dependency count exceeds maximum {MAX_DEPENDENCIES} (VR-2).")
            continue

        version = str(info.get("version") or "").strip()
        if not version:
            continue
        validate_package_name("npm", name)
        validate_version(version)

        source = resolved or "unspecified-source"
        triple = (name, version, source)
        if triple in tuple_to_id:
            pkg_id = tuple_to_id[triple]
        else:
            base_id = f"npm:{name}@{version}"
            pkg_id = base_id if base_id not in pkgs else f"{base_id}#alt-{len(pkgs)}"
            tuple_to_id[triple] = pkg_id

            scripts = info.get("scripts") if isinstance(info.get("scripts"), dict) else {}
            has_install = bool(
                info.get("hasInstallScript")
                or any(k in scripts for k in ("preinstall", "install", "postinstall"))
            )
            unsupported = _is_unsupported_npm_resolved(resolved) or (not resolved)
            incomplete_reason = None
            status = "complete"
            if _is_unsupported_npm_resolved(resolved):
                status = "incomplete"
                incomplete_reason = f"VR-4: Unsupported non-registry/local/VCS dependency source: {strip_control_chars(resolved, single_line=True)}"
            elif not resolved:
                status = "incomplete"
                incomplete_reason = "VR-4: Package entry is missing a 'resolved' registry URL."

            # SECURITY (C1): Ignore _pkgcage_fixture on untrusted uploads
            raw_meta = info.get("_pkgcage_fixture") if (allow_fixture_meta and isinstance(info.get("_pkgcage_fixture"), dict)) else {}

            pkgs[pkg_id] = {
                "id": pkg_id,
                "ecosystem": "npm",
                "name": name,
                "normalized_name": name.lower(),
                "version": version,
                "source": strip_control_chars(source, single_line=True),
                "integrity": info.get("integrity") if isinstance(info.get("integrity"), str) else None,
                "description": strip_control_chars(str(info.get("description") or "")),
                "direct": (name in direct_names and key.count("node_modules/") == 1) or (not direct_names and key.count("node_modules/") == 1),
                "parents": [],
                "paths": [],
                "analysis_status": status,
                "incomplete_reason": incomplete_reason,
                "has_install_script": has_install,
                "os": info.get("os") if isinstance(info.get("os"), list) else None,
                "raw_meta": raw_meta,
            }
            if len(pkgs) > MAX_DEPENDENCIES:
                raise ValidationError(f"Dependency count exceeds maximum {MAX_DEPENDENCIES} (VR-2).")

        path_to_id[key] = pkg_id
        if key not in install_paths_by_id.setdefault(pkg_id, []):
            install_paths_by_id[pkg_id].append(key)
        deps = (
            list((info.get("dependencies") or {}).keys())
            + list((info.get("optionalDependencies") or {}).keys())
            + list((info.get("peerDependencies") or {}).keys())
        )
        prev = dep_specs.get(pkg_id, (key, []))
        dep_specs[pkg_id] = (key, sorted(set(prev[1] + deps)))

    def resolve_dep(from_path: str, dep_name: str) -> str | None:
        # Walk up node_modules/ ancestors per npm resolution algorithm (EC-2)
        cur = from_path
        while True:
            candidate = f"{cur}/node_modules/{dep_name}" if cur else f"node_modules/{dep_name}"
            if candidate in path_to_id:
                return path_to_id[candidate]
            if not cur:
                return None
            idx = cur.rfind("/node_modules/")
            cur = cur[:idx] if idx >= 0 else ""

    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()

    for pkg in pkgs.values():
        if pkg["direct"]:
            edges.append({"from": project_name, "to": pkg["id"]})
            seen_edges.add((project_name, pkg["id"]))
            pkg["parents"].append(project_name)

    for pkg_id, (node_path, deps) in dep_specs.items():
        for dname in deps:
            target = resolve_dep(node_path, dname)
            if not target or (pkg_id, target) in seen_edges:
                continue
            seen_edges.add((pkg_id, target))
            edges.append({"from": pkg_id, "to": target})
            if pkg_id not in pkgs[target]["parents"]:
                pkgs[target]["parents"].append(pkg_id)

    _annotate_cycles_and_paths(project_name, pkgs, edges)
    return {
        "project_name": project_name,
        "project_version": project_version,
        "lockfile": filename,
        "lockfile_format": fmt,
        "ecosystem": "npm",
        "packages": list(pkgs.values()),
        "edges": edges,
        "install_paths": install_paths_by_id,
    }


def _join_continuations(content: str) -> list[tuple[int, str]]:
    """Join pip-compile backslash line continuations while keeping original line numbers."""
    logical: list[tuple[int, str]] = []
    buf = ""
    start_ln = 1
    for lineno, raw in enumerate(content.splitlines(), start=1):
        stripped = raw.rstrip()
        if not buf:
            start_ln = lineno
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += raw
            logical.append((start_ln, buf))
            buf = ""
    if buf:
        logical.append((start_ln, buf))
    return logical


def _parse_requirements_txt(filename: str, content: str, *, allow_fixture_meta: bool = False) -> dict[str, Any]:
    from .fixtures import PYPI_IMPORT_FIXTURE_META
    project_name = "python-project"
    pkgs: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    active_index = "https://pypi.org/simple"

    for lineno, raw_line in _join_continuations(content):
        no_comment = raw_line.strip()
        if not no_comment or no_comment.startswith("#"):
            continue
        # Track active index URLs cleanly
        if no_comment.startswith("--index-url "):
            active_index = strip_control_chars(no_comment.split(" ", 1)[1].strip(), single_line=True)
            continue
        if no_comment.startswith("--extra-index-url "):
            active_index = strip_control_chars(no_comment.split(" ", 1)[1].strip(), single_line=True)
            continue

        # VR-4: nested -r include file cannot be resolved in single-file scan -> mark incomplete
        if no_comment.startswith(("-r ", "--requirement ")):
            inc_target = strip_control_chars(no_comment.split(None, 1)[1].strip(), single_line=True)
            pkg_id = f"pypi:include-line-{lineno}"
            pkgs[pkg_id] = {
                "id": pkg_id,
                "ecosystem": "pypi",
                "name": inc_target or f"include-{lineno}",
                "normalized_name": normalize_pypi_name(re.sub(r"[^A-Za-z0-9._-]", "-", inc_target or f"include-{lineno}")),
                "version": f"include-line-{lineno}",
                "source": inc_target,
                "integrity": None,
                "description": f"Included requirements file at line {lineno} (VR-4)",
                "direct": True,
                "parents": [project_name],
                "paths": [[project_name, pkg_id]],
                "analysis_status": "incomplete",
                "incomplete_reason": f"VR-4 (line {lineno}): Included requirements file '{inc_target}' was not uploaded; scan it directly.",
                "has_install_script": False,
                "os": None,
                "raw_meta": {},
            }
            edges.append({"from": project_name, "to": pkg_id})
            continue

        # Keep URL fragments intact for VCS lines before stripping inline comment
        if no_comment.startswith(("-e ", "git+", "hg+", "svn+", "bzr+", "./", "../", "/")) or " @ " in no_comment or "://" in no_comment:
            clean_src = no_comment.split(" #", 1)[0].strip()
            vcs_name = re.sub(r"[^A-Za-z0-9._-]", "-", clean_src.split("/")[-1].split("#", 1)[0].split(".")[0]) or f"dep-line-{lineno}"
            pkg_id = f"pypi:{vcs_name}==vcs-line-{lineno}"
            pkgs[pkg_id] = {
                "id": pkg_id,
                "ecosystem": "pypi",
                "name": vcs_name,
                "normalized_name": normalize_pypi_name(vcs_name),
                "version": f"vcs-line-{lineno}",
                "source": strip_control_chars(clean_src, single_line=True),
                "integrity": None,
                "description": f"Unsupported direct/VCS/editable dependency at line {lineno} (VR-4)",
                "direct": True,
                "parents": [project_name],
                "paths": [[project_name, pkg_id]],
                "analysis_status": "incomplete",
                "incomplete_reason": f"VR-4 (line {lineno}): Editable, local path, VCS, or direct URL dependency is not supported in the MVP.",
                "has_install_script": False,
                "os": None,
                "raw_meta": {},
            }
            edges.append({"from": project_name, "to": pkg_id})
            continue

        line = no_comment.split(" #", 1)[0].strip()
        if line.startswith("#") or not line:
            continue
        hashes = _HASH_RE.findall(line)
        hash_list = [f"{alg}:{dig.lower()}" for alg, dig in hashes]
        integrity = hash_list[0] if hash_list else None
        spec_part = line.split(";", 1)[0].split("--hash=", 1)[0].strip()
        m = _REQ_PIN_RE.match(spec_part)
        if not m:
            raise ValidationError(
                f"VR-3: Requirement on line {lineno} must be strictly pinned with '==': {raw_line.strip()!r}",
                line=lineno,
            )
        raw_name = m.group(1).split("[", 1)[0]
        validate_package_name("pypi", raw_name)
        version = validate_version(m.group(2))
        norm = normalize_pypi_name(raw_name)
        # EC-6: deduplicate by PEP 503 normalized name + version
        pkg_id = f"pypi:{norm}=={version}"
        if pkg_id in pkgs:
            # Merge additional hashes if present
            if hash_list:
                existing = set(pkgs[pkg_id].get("hashes") or [])
                existing.update(hash_list)
                pkgs[pkg_id]["hashes"] = sorted(existing)
                if not pkgs[pkg_id].get("integrity"):
                    pkgs[pkg_id]["integrity"] = hash_list[0]
            continue

        raw_meta = {"line": lineno}
        if allow_fixture_meta and pkg_id in PYPI_IMPORT_FIXTURE_META:
            raw_meta.update(PYPI_IMPORT_FIXTURE_META[pkg_id])

        pkgs[pkg_id] = {
            "id": pkg_id,
            "ecosystem": "pypi",
            "name": raw_name,
            "normalized_name": norm,
            "version": version,
            "source": active_index,
            "integrity": integrity,
            "hashes": hash_list,
            "description": f"Pinned requirement (line {lineno})",
            "direct": True,
            "parents": [project_name],
            "paths": [],
            "analysis_status": "complete",
            "incomplete_reason": None,
            "has_install_script": False,
            "os": None,
            "raw_meta": raw_meta,
        }
        edges.append({"from": project_name, "to": pkg_id})
        if len(pkgs) > MAX_DEPENDENCIES:
            raise ValidationError(f"Dependency count exceeds maximum {MAX_DEPENDENCIES} (VR-2).")

    _annotate_cycles_and_paths(project_name, pkgs, edges)
    return {
        "project_name": project_name,
        "project_version": "1.0.0",
        "lockfile": filename,
        "lockfile_format": "requirements.txt",
        "ecosystem": "pypi",
        "packages": list(pkgs.values()),
        "edges": edges,
    }


def _annotate_cycles_and_paths(project_name: str, pkgs: dict[str, dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    """Iterative DFS cycle detection (safe for 1000-node chains, EC-4) and shortest-path BFS (FR-7)."""
    adj: dict[str, list[str]] = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e["to"])

    all_nodes = [project_name, *pkgs.keys()]
    color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    cycle_pairs: set[tuple[str, str]] = set()

    for start in all_nodes:
        if color.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        color[start] = 1
        while stack:
            node, idx = stack[-1]
            neighbors = adj.get(node, [])
            if idx < len(neighbors):
                stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                c = color.get(nxt, 0)
                if c == 1:
                    cycle_pairs.add((node, nxt))
                elif c == 0:
                    color[nxt] = 1
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()

    for e in edges:
        if (e["from"], e["to"]) in cycle_pairs:
            e["cycle"] = True
            src = pkgs.get(e["from"])
            tgt = pkgs.get(e["to"])
            if src:
                src["cycle_note"] = f"EC-4: Circular dependency back-edge to {e['to']} terminated cleanly."
            if tgt and not tgt.get("cycle_note"):
                tgt["cycle_note"] = f"EC-4: Participates in cycle with {e['from']} (shown once)."

    parent_map: dict[str, str | None] = {project_name: None}
    q = deque([project_name])
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in parent_map:
                parent_map[nxt] = cur
                q.append(nxt)

    for pid, pkg in pkgs.items():
        if pkg.get("paths"):
            continue
        if pid in parent_map:
            path = []
            node: str | None = pid
            while node is not None:
                path.append(node)
                node = parent_map.get(node)
            pkg["paths"] = [list(reversed(path))]
        else:
            pkg["paths"] = [["unknown parent", pid]]
            edges.append({"from": "unknown", "to": pid, "unknown_parent": True})


def _parse_simple_multi_eco(filename: str, fmt: str, eco: str, project: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    if len(items) > MAX_DEPENDENCIES:
        raise ValidationError(f"Dependency count exceeds maximum {MAX_DEPENDENCIES} (VR-2).")
    pkgs: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for it in items:
        pid = it["id"]
        if pid in pkgs:
            continue
        pkgs[pid] = it
        edges.append({"from": project, "to": pid})
    _annotate_cycles_and_paths(project, pkgs, edges)
    return {
        "project_name": project,
        "project_version": "1.0.0",
        "lockfile": filename,
        "lockfile_format": fmt,
        "ecosystem": eco,
        "packages": list(pkgs.values()),
        "edges": edges,
    }


def _parse_cargo_lock(filename: str, content: str) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    blocks = re.split(r"\[\[package\]\]", content)[1:]
    for blk in blocks:
        nm = re.search(r'^\s*name\s*=\s*"([^"]+)"', blk, re.MULTILINE)
        vm = re.search(r'^\s*version\s*=\s*"([^"]+)"', blk, re.MULTILINE)
        if not (nm and vm):
            continue
        sm = re.search(r'^\s*source\s*=\s*"([^"]+)"', blk, re.MULTILINE)
        cm = re.search(r'^\s*checksum\s*=\s*"([a-fA-F0-9]{64})"', blk, re.MULTILINE)
        name, ver = nm.group(1), vm.group(1)
        src = sm.group(1) if sm else "https://crates.io"
        items.append({
            "id": f"cargo:{name}@{ver}", "ecosystem": "cargo", "name": name,
            "normalized_name": normalize_pypi_name(name), "version": ver,
            "source": strip_control_chars(src, single_line=True),
            "integrity": f"sha256:{cm.group(1).lower()}" if cm else None,
            "description": "Cargo crate from Cargo.lock", "direct": True,
            "parents": ["rust-project"], "paths": [], "analysis_status": "complete",
            "incomplete_reason": None, "has_install_script": name.endswith("-sys"), "os": None, "raw_meta": {},
        })
    return _parse_simple_multi_eco(filename, "Cargo.lock", "cargo", "rust-project", items)


def _parse_go_sum(filename: str, content: str) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in content.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod, ver, h = parts[0], parts[1].replace("/go.mod", ""), parts[2]
        key = f"{mod}@{ver}"
        if key in seen:
            continue
        seen.add(key)
        items.append({
            "id": f"go:{mod}@{ver}", "ecosystem": "go", "name": mod,
            "normalized_name": mod.lower(), "version": ver,
            "source": "https://proxy.golang.org",
            "integrity": strip_control_chars(h, single_line=True) if h.startswith("h1:") else None,
            "description": "Go module from go.sum", "direct": True,
            "parents": ["go-project"], "paths": [], "analysis_status": "complete",
            "incomplete_reason": None, "has_install_script": False, "os": None, "raw_meta": {},
        })
    return _parse_simple_multi_eco(filename, "go.sum", "go", "go-project", items)


def _parse_gemfile_lock(filename: str, content: str) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    in_specs = False
    for line in content.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        if not in_specs:
            continue
        m = re.match(r"^    ([A-Za-z0-9._-]+) \(([A-Za-z0-9._+-]+)\)\s*$", line)
        if m:
            name, ver = m.group(1), m.group(2)
            items.append({
                "id": f"rubygems:{name}@{ver}", "ecosystem": "rubygems", "name": name,
                "normalized_name": normalize_pypi_name(name), "version": ver,
                "source": "https://rubygems.org", "integrity": None,
                "description": "Ruby gem from Gemfile.lock", "direct": True,
                "parents": ["ruby-project"], "paths": [], "analysis_status": "complete",
                "incomplete_reason": None, "has_install_script": False, "os": None, "raw_meta": {},
            })
    return _parse_simple_multi_eco(filename, "Gemfile.lock", "rubygems", "ruby-project", items)


def _parse_composer_lock(filename: str, data: dict[str, Any]) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for sec in ("packages", "packages-dev"):
        for pkg in (data.get(sec) or []):
            if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
                continue
            name, ver = str(pkg["name"]), str(pkg["version"])
            scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
            has_hook = any(k in scripts for k in ("post-install-cmd", "post-update-cmd", "pre-autoload-dump"))
            sha = (pkg.get("dist") or {}).get("shasum") if isinstance(pkg.get("dist"), dict) else None
            items.append({
                "id": f"composer:{name}@{ver}", "ecosystem": "composer", "name": name,
                "normalized_name": name.lower(), "version": ver,
                "source": "https://repo.packagist.org",
                "integrity": f"sha1:{sha}" if sha else None,
                "description": strip_control_chars(str(pkg.get("description") or "Composer package"), single_line=True),
                "direct": sec == "packages", "parents": ["php-project"], "paths": [],
                "analysis_status": "complete", "incomplete_reason": None,
                "has_install_script": has_hook, "os": None, "raw_meta": {},
            })
    return _parse_simple_multi_eco(filename, "composer.lock", "composer", "php-project", items)


def _parse_pom_xml(filename: str, content: str) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for m in re.finditer(r"<dependency>([\s\S]*?)</dependency>", content):
        blk = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", blk)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", blk)
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", blk)
        if g and a:
            gid, aid = g.group(1), a.group(1)
            ver = v.group(1) if v else "managed"
            full = f"{gid}:{aid}"
            items.append({
                "id": f"maven:{full}:{ver}", "ecosystem": "maven", "name": full,
                "normalized_name": full.lower(), "version": ver,
                "source": "https://repo.maven.apache.org", "integrity": None,
                "description": "Maven dependency from pom.xml", "direct": True,
                "parents": ["maven-project"], "paths": [], "analysis_status": "complete",
                "incomplete_reason": None, "has_install_script": "plugin" in aid.lower(), "os": None, "raw_meta": {},
            })
    return _parse_simple_multi_eco(filename, "pom.xml", "maven", "maven-project", items)
