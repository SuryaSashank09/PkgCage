"""Zero-dependency pkgcage.yml / JSON configuration loader (SRS VR-6, AUTH-6)."""

from __future__ import annotations

import json
import os
import posixpath
import subprocess
from pathlib import Path
from typing import Any

from .config import DEFAULT_POLICY
from .validation import ValidationError, validate_policy


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "" or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        inner = s[1:-1]
        if s.startswith('"'):
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_list(inner)]
    if s.lstrip("-").isdigit():
        return int(s)
    return s


def _split_inline_list(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and (i == 0 or line[i - 1] != "\\"):
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def parse_simple_yaml(text: str) -> Any:
    """Parse standard pkgcage.yml subset (mappings, sequences, scalars) without PyYAML."""
    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        no_comment = _strip_yaml_comment(raw_line).rstrip()
        if not no_comment.strip():
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        if "\t" in no_comment[:indent]:
            raise ValidationError("YAML indentation must use spaces, not tabs.", field="configuration")
        lines.append((indent, no_comment.lstrip(" ")))

    if not lines:
        return {}

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        indent, content = lines[idx]
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while idx < len(lines):
                cur_indent, cur_txt = lines[idx]
                if cur_indent < min_indent or not (cur_txt.startswith("- ") or cur_txt == "-"):
                    break
                rest = cur_txt[2:].strip() if cur_txt.startswith("- ") else ""
                idx += 1
                if not rest:
                    if idx < len(lines) and lines[idx][0] > cur_indent:
                        val, idx = _parse_block(idx, lines[idx][0])
                        items.append(val)
                    else:
                        items.append(None)
                elif ":" in rest and not rest.startswith(('"', "'")):
                    # Inline mapping item under '- key: val'
                    k, _, v = rest.partition(":")
                    obj: dict[str, Any] = {}
                    k = k.strip()
                    v = v.strip()
                    if v:
                        obj[k] = _parse_scalar(v)
                    elif idx < len(lines) and lines[idx][0] > cur_indent + 2:
                        obj[k], idx = _parse_block(idx, lines[idx][0])
                    else:
                        obj[k] = None
                    # Consume sibling keys indented under the list item
                    if idx < len(lines) and lines[idx][0] > cur_indent and not lines[idx][1].startswith("-"):
                        more, idx = _parse_mapping(idx, lines[idx][0])
                        obj.update(more)
                    items.append(obj)
                else:
                    items.append(_parse_scalar(rest))
            return items, idx
        return _parse_mapping(idx, indent)

    def _parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while idx < len(lines):
            cur_indent, cur_txt = lines[idx]
            if cur_indent < map_indent or cur_txt.startswith("- ") or cur_txt == "-":
                break
            if cur_indent > map_indent:
                raise ValidationError(f"Unexpected YAML indentation near: {cur_txt}", field="configuration")
            if ":" not in cur_txt:
                raise ValidationError(f"Expected 'key: value' in YAML near: {cur_txt}", field="configuration")
            key_raw, _, val_raw = cur_txt.partition(":")
            key = str(_parse_scalar(key_raw.strip()))
            val_s = val_raw.strip()
            idx += 1
            if val_s:
                mapping[key] = _parse_scalar(val_s)
            elif idx < len(lines) and lines[idx][0] > cur_indent:
                val, idx = _parse_block(idx, lines[idx][0])
                mapping[key] = val
            elif idx < len(lines) and lines[idx][0] == cur_indent and (lines[idx][1].startswith("- ") or lines[idx][1] == "-"):
                val, idx = _parse_block(idx, cur_indent)
                mapping[key] = val
            else:
                mapping[key] = [] if key in ("private_name_patterns", "allowlist") else None
        return mapping, idx

    parsed, _ = _parse_block(0, lines[0][0])
    return parsed


def parse_config_text(raw_text: str, *, suffix: str = ".yml", source_label: str = "configuration") -> dict[str, Any]:
    """Parse and strictly validate configuration text (YAML subset or JSON)."""
    if not raw_text.strip():
        return validate_policy({})

    stripped = raw_text.lstrip()
    if suffix.lower() == ".json" or stripped.startswith("{"):
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON in {source_label}: {exc.msg}", line=exc.lineno, field="config") from exc
    else:
        try:
            import yaml  # type: ignore[import-not-found]
            data = yaml.safe_load(raw_text)
        except ImportError:
            data = parse_simple_yaml(raw_text)
        except Exception as exc:
            raise ValidationError(f"Invalid YAML in {source_label}: {exc}", field="config") from exc

    return validate_policy(data)


def resolve_base_branch_config(
    config_rel_path: str,
    base_ref: str,
    repo_dir: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Load policy strictly from origin/<base_ref> (AUTH-6), never from PR checkout CWD.

    - Fails closed (ValidationError) if base_ref/path is unsafe, origin/<base_ref> cannot be
      resolved in Git, or the base-branch config is malformed/invalid.
    - Returns built-in DEFAULT_POLICY if origin/<base_ref> exists and has no config file.
    """
    ref = (base_ref or "").strip()
    if not ref or ref.startswith("-") or any(ord(c) < 32 or c in " \t~^:?*[\\@{}" for c in ref) or ".." in ref:
        raise ValidationError(f"AUTH-6: Unsafe or empty base branch reference: {base_ref!r}", field="base-branch")

    clean_rel = posixpath.normpath((config_rel_path or "pkgcage.yml").replace("\\", "/").strip())
    if (
        not clean_rel
        or clean_rel in (".", "..")
        or clean_rel.startswith(("/", "../"))
        or ":" in clean_rel
        or any(ord(c) < 32 for c in clean_rel)
    ):
        raise ValidationError(f"AUTH-6: Invalid config relative path: {config_rel_path!r}", field="config")

    cwd = str(repo_dir) if repo_dir is not None else None
    remote_ref = f"origin/{ref}"
    verify = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/remotes/{remote_ref}"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if verify.returncode != 0:
        raise ValidationError(
            f"AUTH-6: Cannot verify base branch '{remote_ref}' in Git; fetch base ref before scanning PRs.",
            field="base-branch",
        )

    spec = f"refs/remotes/{remote_ref}:{clean_rel}"
    exists = subprocess.run(
        ["git", "cat-file", "-e", spec],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if exists.returncode != 0:
        pol = json.loads(json.dumps(DEFAULT_POLICY))
        pol["source_branch"] = ref
        return pol, f"default_policy (no {clean_rel} on {remote_ref})"

    show = subprocess.run(
        ["git", "show", spec],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=10,
        check=False,
    )
    if show.returncode != 0:
        raise ValidationError(f"AUTH-6: Unable to read {clean_rel} from {remote_ref}.", field="config")

    suffix = Path(clean_rel).suffix or ".yml"
    pol = parse_config_text(show.stdout, suffix=suffix, source_label=f"{remote_ref}:{clean_rel}")
    pol["source_branch"] = ref
    return pol, f"{remote_ref}:{clean_rel}"


def load_config_file(config_path: str | Path | None, *, allow_cwd_default: bool = True) -> dict[str, Any]:
    """Load and strictly validate pkgcage.yml / JSON config (exit 2 on VR-6 violation)."""
    if config_path is None:
        in_pr_env = bool(os.environ.get("GITHUB_BASE_REF", "").strip())
        default_yml = Path("pkgcage.yml")
        if not allow_cwd_default or in_pr_env or not default_yml.is_file():
            return json.loads(json.dumps(DEFAULT_POLICY))
        path = default_yml
    else:
        path = Path(config_path)
        if not path.is_file():
            raise ValidationError(f"Configuration file not found: {path}", field="config")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"Cannot read configuration file {path} as UTF-8: {exc}", field="config") from exc

    return parse_config_text(raw_text, suffix=path.suffix, source_label=str(path))
