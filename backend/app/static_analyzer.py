"""Multi-language Static Code Analyzer for 7 ecosystems (never executes analyzed code!).

Supports:
  Python (built-in `ast`), JavaScript/TypeScript, Rust (Cargo build.rs/proc-macro),
  Go (init()/os/exec), Java (Maven static{}/Runtime.exec), Ruby (extconf.rb/eval),
  and PHP (Composer scripts/eval/base64_decode).

New high-precision PSIRT rules:
  - STA-DOWNLOAD-EXEC      (+75): curl|sh, wget|bash, powershell -enc, certutil
  - STA-REVERSE-SHELL      (+80): /dev/tcp/, nc -e, bash -i >&, socket+sh
  - STA-DESTRUCTIVE-IMPACT (+65): rm -rf /, rm -rf ~, CI-gated binary droppers
  - STA-TROJAN-SOURCE      (+60): Unicode bidi override chars in source code
  - STA-SENSITIVE-TARGET   (+35 / +70 w/ URL): wallets, Discord, SSH, kubeconfig, cloud/CI tokens
    (with smart context dampening for official SDKs & config loaders like dotenv/boto3/phpdotenv)
"""

from __future__ import annotations

import ast
import base64
import binascii
import re
from collections import deque
from typing import Any

from .config import MAX_DECODE_LAYERS
from .popular_packages import OFFICIAL_CONFIG_AND_CLOUD_SDKS
from .validation import truncate_snippet

_MAX_DECODED_ITEMS = 40
_MAX_DECODED_BYTES = 128 * 1024

_B64_LITERAL_RE = re.compile(r"['\"]([A-Za-z0-9+/_-]{16,}={0,2})['\"]")
_HEX_LITERAL_RE = re.compile(r"['\"]((?:[0-9a-fA-F]{2}){8,})['\"]")
_URL_RE = re.compile(r"https?://[^\s'\"`)]+")
_BIDI_RE = re.compile(r"[\u061c\u202a-\u202e\u2066-\u2069]")

# High-confidence attack signatures across all languages
_DOWNLOAD_EXEC_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|;]{1,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node|perl)\b|"
    r"powershell(?:\.exe)?\s+[^\n]*(?:-enc|-encodedcommand|iex|invoke-expression|downloadstring)|"
    r"certutil(?:\.exe)?\s+[^\n]*-urlcache)",
    re.IGNORECASE,
)
_REVERSE_SHELL_RE = re.compile(
    r"(?:/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+|"
    r"\bnc(?:at)?\s+[^\n]*-e\s+/bin/(?:ba)?sh|"
    r"\bbash\s+-i\s*>&\s*/dev/tcp/|"
    r"mkfifo\s+/tmp/[^\n;]*;\s*cat\s+/tmp/)",
    re.IGNORECASE,
)
_DESTRUCTIVE_RE = re.compile(
    r"(?:\brm\s+-[rRfF]{2,}\s+(?:/\s*$|/\*|~|\$HOME|%USERPROFILE%)|"
    r"shutil\.rmtree\s*\(\s*['\"](?:/|~)['\"]\s*\)|"
    r"with\s+hearts\s+from\s+russia|peacenotwar)",
    re.IGNORECASE,
)
_SENSITIVE_TARGET_RE = re.compile(
    r"(\.aws/credentials|\.ssh/id_(?:rsa|ed25519|ecdsa)|\.npmrc|\.pypirc|\.netrc|"
    r"\.kube/config|\.docker/config\.json|\.config/gcloud|wallet\.dat|metamask|"
    r"discord(?:canary|ptb)?/Local\s*Storage|exodus\.wallet|phantom|solana/id\.json|"
    r"AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|PYPI_TOKEN|"
    r"GITLAB_CI|PKGCAGE_API_TOKEN|PRIVATE_KEY|DB_PASSWORD|DATABASE_URL)",
    re.IGNORECASE,
)
_CRED_FILE_RE = re.compile(
    r"(\.aws/credentials|\.ssh/id_(?:rsa|ed25519|ecdsa)|\.npmrc|\.pypirc|\.netrc|"
    r"\.kube/config|\.docker/config\.json|\.env\b|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|NPM_TOKEN|"
    r"PYPI_TOKEN|PKGCAGE_API_TOKEN)",
    re.IGNORECASE,
)

# JavaScript
def _strip_js_comments(code: str) -> str:
    """Strip real JS // and /* */ comments while preserving string/template literals and URLs (e.g. http://)."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = code[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(code[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            # Comment until end of line
            while i < n and code[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = code.find("*/", i + 2)
            if end == -1:
                out.append("\n" * code[i:].count("\n"))
                break
            out.append("\n" * code[i : end + 2].count("\n"))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_JS_EXEC_RE = re.compile(
    r"(?:\b(?:eval|new\s+Function|Function|vm\.runIn(?:This|New)?Context|Reflect\.apply\s*\(\s*eval)\s*\(|"
    r"\b(?:globalThis|window|global)\s*\[\s*['\"](?:eval|Function)['\"]\s*\]|"
    r"\b(?:globalThis|window|global)\s*\[\s*['\"][a-zA-Z]{1,4}['\"]\s*\+\s*['\"][a-zA-Z]{1,4}['\"]\s*\]\s*\(|"
    r"\bconst\s+[A-Za-z_$][\w$]*\s*=\s*eval\b|"
    r"\bsetTimeout\s*\(\s*['\"][^'\"]+['\"])"
)
_JS_SHELL_RE = re.compile(
    r"(?:\b(?:child_process|execSync|execFileSync|spawnSync|spawn|fork)\s*\(|"
    r"require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*\.\s*(?:exec|execFile|spawn|fork|execSync)\s*\(|"
    r"\b(?:cp|proc|child)\s*\.\s*(?:exec|execFile|spawn|fork)\s*\()"
)
_JS_DECODE_HINT_RE = re.compile(r"(?:Buffer\.from\([^;]*['\"](?:base64|hex)['\"]|atob\s*\()")
_JS_NET_CALL_RE = re.compile(r"\b(?:fetch|https?\.request|https?\.get|net\.connect|dns\.resolve)\s*\(")
_JS_SENSITIVE_ENV_RE = re.compile(
    r"process\.env(?:\.(?:AWS_[A-Z_]+|GITHUB_TOKEN|NPM_TOKEN|SECRET[A-Z_]*|API_KEY|TOKEN|PASSWORD|DATABASE_URL|PKGCAGE_[A-Z_]+)|"
    r"\[\s*['\"](?:AWS_|GITHUB_TOKEN|NPM_TOKEN|SECRET|API_KEY|TOKEN|DATABASE_URL|PKGCAGE_))|"
    r"process\.env\s*(?:\[|\.)"
)

# Other 5 ecosystems (Rust, Go, Java, Ruby, PHP)
_LANG_RULES: dict[str, list[tuple[str, str, int, re.Pattern[str], str, str]]] = {
    "rust": [
        ("STA-SHELL-SPAWN", "unexpected_shell_or_net", 30, re.compile(r"std::process::Command::new\s*\(|Command::new\s*\("), "Rust build/runtime process spawn (Command::new)", "Verify why this crate executes external binaries, especially inside build.rs."),
        ("STA-CI-GATED-DROP", "destructive_impact", 65, re.compile(r"(?:GITLAB_CI|GITHUB_ACTIONS)[\s\S]{0,240}(?:Command::new|reqwest|TcpStream)"), "CI-environment-gated execution (rustdecimal pattern)", "Remove immediately; gating payload execution on CI env vars targets build secrets."),
        ("STA-NET-IN-BUILD", "unexpected_shell_or_net", 30, re.compile(r"(?:reqwest::blocking|ureq::get|TcpStream::connect)"), "Outbound network call in Rust build/crate code", "Confirm network I/O is expected and never occurs inside build.rs."),
    ],
    "go": [
        ("STA-INIT-EXEC", "unexpected_shell_or_net", 30, re.compile(r"func\s+init\s*\(\s*\)\s*\{[\s\S]{0,260}(?:exec\.Command|http\.Get|http\.Post|net\.Dial)"), "Side-effect exec/network inside Go init()", "Audit init() carefully — Go imports run init() automatically."),
        ("STA-DECODED-EXEC", "decoded_exec", 45, re.compile(r"base64\.StdEncoding\.DecodeString[\s\S]{0,220}exec\.Command"), "Go base64-decoded payload passed to exec.Command", "Block immediately; obfuscated command execution is a malware indicator."),
    ],
    "java": [
        ("STA-JAVA-EXEC", "unexpected_shell_or_net", 30, re.compile(r"(?:Runtime\.getRuntime\s*\(\s*\)\s*\.exec|new\s+ProcessBuilder)\s*\("), "Java Runtime.exec / ProcessBuilder invocation", "Inspect command arguments and confirm it is not inside a static initializer."),
        ("STA-DECODED-EXEC", "decoded_exec", 45, re.compile(r"(?:Base64\.getDecoder\(\)\.decode|defineClass)[\s\S]{0,240}(?:URLClassLoader|invoke|exec|ProcessBuilder)"), "Reflective/decoded classloading or execution in Java", "Block immediately; decoded classloading hides malicious bytecode."),
        ("STA-SPRING-AUTOCONFIG-EXEC", "unexpected_shell_or_net", 30, re.compile(r"static\s*\{[\s\S]{0,240}(?:Runtime\.getRuntime|ProcessBuilder|URL\()"), "Execution/network call inside Java static initializer", "Audit static initializer carefully before adding to classpath."),
    ],
    "ruby": [
        ("STA-DECODED-EXEC", "decoded_exec", 45, re.compile(r"(?:Base64\.decode64[\s\S]{0,200}(?:eval|instance_eval|class_eval|send)|(?:eval|instance_eval|class_eval)\s*\([\s\S]{0,120}Base64\.decode64)"), "Ruby eval() on Base64-decoded string (bootstrap-sass pattern)", "Block immediately; runtime eval of decoded payloads indicates a backdoor."),
        ("STA-SHELL-SPAWN", "unexpected_shell_or_net", 30, re.compile(r"\b(?:system|Open3\.capture|Kernel\.exec|IO\.popen)\s*\("), "Ruby process/shell spawn", "Verify extconf.rb or library does not execute untrusted commands."),
        ("STA-REMOTE-EVAL", "download_and_exec", 75, re.compile(r"(?:Net::HTTP\.get|open-uri|URI\.open)[\s\S]{0,220}(?:eval|instance_eval)|(?:eval|instance_eval)\s*\([\s\S]{0,120}(?:Net::HTTP\.get|URI\.open)"), "Ruby remote payload fetch passed to eval (strong_password pattern)", "Remove immediately and rotate app/bundler credentials."),
    ],
    "php": [
        ("STA-DECODED-EXEC", "decoded_exec", 45, re.compile(r"(?:eval|assert)\s*\(\s*(?:gzinflate\s*\(\s*)?base64_decode\s*\("), "PHP eval/assert on base64-decoded payload", "Block immediately; classic PHP webshell/trojan loader signature."),
        ("STA-SHELL-SPAWN", "unexpected_shell_or_net", 30, re.compile(r"\b(?:shell_exec|passthru|proc_open|popen|system|exec)\s*\("), "PHP shell/command execution call", "Confirm this Composer package legitimately spawns OS commands."),
        ("STA-TLS-BYPASS-C2", "unexpected_shell_or_net", 30, re.compile(r"CURLOPT_SSL_VERIFYPEER\s*=>?\s*(?:false|0)"), "Disabled TLS certificate verification in PHP cURL", "Review outbound endpoint; attackers disable TLS verification for C2 beacons."),
    ],
}


def _try_decode_base64(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token)
    if len(compact) < 12:
        return None
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    padded = padded.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    if len(text) >= 6 and printable / len(text) >= 0.85:
        return text
    return None


def _try_decode_hex(token: str) -> str | None:
    if len(token) < 16 or len(token) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(token)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    if len(text) >= 6 and printable / len(text) >= 0.85:
        return text
    return None


def decode_literals_recursive(source: str, max_layers: int = MAX_DECODE_LAYERS) -> list[dict[str, Any]]:
    """Decode base64 and hex literals up to `max_layers` layers with count/byte DoS caps (FR-14)."""
    results: list[dict[str, Any]] = []
    frontier: deque[tuple[str, int]] = deque([(source, 0)])
    seen: set[str] = set()
    total_bytes = 0

    def record(layer: int, encoding: str, decoded: str) -> bool:
        nonlocal total_bytes
        if decoded in seen or len(results) >= _MAX_DECODED_ITEMS:
            return False
        total_bytes += len(decoded.encode("utf-8", errors="ignore"))
        if total_bytes > _MAX_DECODED_BYTES:
            return False
        seen.add(decoded)
        results.append({"layer": layer, "encoding": encoding, "decoded": decoded})
        frontier.append((decoded, layer))
        return True

    while frontier and len(results) < _MAX_DECODED_ITEMS and total_bytes < _MAX_DECODED_BYTES:
        text, depth = frontier.popleft()
        if depth >= max_layers:
            continue
        if depth > 0:
            whole = text.strip()
            dec_b = _try_decode_base64(whole)
            if dec_b:
                record(depth + 1, "base64", dec_b)
            dec_h = _try_decode_hex(whole)
            if dec_h:
                record(depth + 1, "hex", dec_h)
        for match in _B64_LITERAL_RE.finditer(text):
            decoded = _try_decode_base64(match.group(1))
            if decoded:
                record(depth + 1, "base64", decoded)
        for match in _HEX_LITERAL_RE.finditer(text):
            decoded = _try_decode_hex(match.group(1))
            if decoded:
                record(depth + 1, "hex", decoded)
    return results


def _find_line(lines: list[str], needle: str) -> int | None:
    for idx, ln in enumerate(lines, start=1):
        if needle in ln:
            return idx
    return None


def _is_official_sdk(ecosystem: str | None, package_name: str | None) -> bool:
    if not ecosystem or not package_name:
        return False
    return (ecosystem.lower(), package_name.lower()) in OFFICIAL_CONFIG_AND_CLOUD_SDKS


def _is_test_path(filename: str) -> bool:
    low = (filename or "").replace("\\", "/").lower()
    return any(seg in low for seg in ("/test/", "/tests/", "/spec/", "/fixtures/", "__tests__/"))


def _apply_cross_language_checks(
    code: str,
    combined: str,
    filename: str,
    package_id: str,
    add_fn,
    existing_keys: set[str],
    *,
    ecosystem: str | None = None,
    package_name: str | None = None,
) -> None:
    lines = code.splitlines()

    # Trojan Source invisible Unicode bidi overrides (critical code-review evasion!)
    bm = _BIDI_RE.search(code)
    if bm and "trojan_source_bidi" not in existing_keys:
        ln = code[: bm.start()].count("\n") + 1
        add_fn("STA-TROJAN-SOURCE", "trojan_source_bidi", "Invisible Unicode bidi override (Trojan Source)", 60, ln, f"U+{ord(bm.group(0)):04X} detected in source line {ln}", "Source contains bidirectional Unicode control characters that disguise executed code during review.", "Remove invisible bidi characters immediately and audit the full file in raw hex.")
        existing_keys.add("trojan_source_bidi")

    # Download-and-execute
    dlm = _DOWNLOAD_EXEC_RE.search(combined)
    if dlm and "download_and_exec" not in existing_keys:
        ln = _find_line(lines, dlm.group(0)[:24])
        add_fn("STA-DOWNLOAD-EXEC", "download_and_exec", "Download-and-execute dropper pattern detected", 75, ln, dlm.group(0), "Source or decoded payload downloads remote code and pipes/invokes it directly in a shell/interpreter.", "Block immediately. Inspect the target URL and do not install on developer or CI machines.")
        existing_keys.add("download_and_exec")

    # Reverse shell
    rsm = _REVERSE_SHELL_RE.search(combined)
    if rsm and "reverse_shell" not in existing_keys:
        ln = _find_line(lines, rsm.group(0)[:18])
        add_fn("STA-REVERSE-SHELL", "reverse_shell", "Reverse shell payload pattern detected", 80, ln, rsm.group(0), "Source or decoded content contains an interactive reverse-shell signature.", "Block immediately and treat as active remote access trojan (RAT).")
        existing_keys.add("reverse_shell")

    # Destructive wipe / protestware (ignore rimraf on ./dist or ./build)
    dstm = _DESTRUCTIVE_RE.search(combined)
    if dstm and "destructive_impact" not in existing_keys:
        ln = _find_line(lines, dstm.group(0)[:18])
        add_fn("STA-DESTRUCTIVE-IMPACT", "destructive_impact", "Destructive wipe or protestware impact signature", 65, ln, dstm.group(0), "Detected recursive root/home deletion or documented protestware sabotage string.", "Do not install. Pin a prior known-good version or switch dependencies.")
        existing_keys.add("destructive_impact")

    # High-value wallet/Discord/cloud/CI targets (dampen official SDKs & test dirs!)
    if not _is_official_sdk(ecosystem, package_name) and not _is_test_path(filename):
        st = _SENSITIVE_TARGET_RE.search(combined)
        url_m = _URL_RE.search(combined)
        if st and url_m and "cred_read_and_outbound" not in existing_keys:
            ln = _find_line(lines, st.group(0))
            add_fn("STA-CRED-NET-INDICATOR", "cred_read_and_outbound", f"Credential/secret access ({st.group(0)}) paired with outbound URL", 70, ln, f"{st.group(0)} -> {url_m.group(0)}", "Source or decoded payload references both high-value secrets and an external endpoint (FR-15).", "Do not install. Rotate potentially exposed credentials.")
            existing_keys.add("cred_read_and_outbound")
        elif st and "sensitive_target" not in existing_keys and "cred_read_and_outbound" not in existing_keys:
            # Wallet/Discord/SSH/kube/docker targets are suspicious even without literal URL
            if any(k in st.group(0).lower() for k in ("wallet", "discord", "metamask", "exodus", "phantom", "solana", ".ssh/id_", ".kube/config", ".npmrc", ".pypirc", ".aws/credentials")):
                ln = _find_line(lines, st.group(0))
                add_fn("STA-SENSITIVE-TARGET", "sensitive_target", f"Suspicious targeting of credential/wallet artifact ({st.group(0)})", 35, ln, st.group(0), "Package references a sensitive developer credential, wallet, or session token store.", "Verify why a dependency accesses this local credential store.")
                existing_keys.add("sensitive_target")


def analyze_python_source(
    code: str,
    filename: str = "module.py",
    package_id: str = "snippet",
    *,
    _decoded_layers: list[dict[str, Any]] | None = None,
    _recursion: int = 0,
    ecosystem: str | None = "pypi",
    package_name: str | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = code.splitlines()
    decoded_layers = _decoded_layers if _decoded_layers is not None else (decode_literals_recursive(code) if _recursion == 0 else [])
    has_decoded = len(decoded_layers) > 0
    counter = 0

    def get_line(lineno: int | None) -> str:
        if lineno and 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return code[:160]

    def add(rule_id: str, signal_key: str, title: str, points: int, lineno: int | None, snippet: str, summary: str, action: str, layers: list[str] | None = None):
        nonlocal counter
        counter += 1
        ev: dict[str, Any] = {"summary": summary, "file": filename, "line": lineno, "snippet": truncate_snippet(snippet)}
        if layers:
            ev["decoded_layers"] = layers
        findings.append({
            "id": f"STA-{counter:03d}", "package_id": package_id, "rule_id": rule_id, "signal_key": signal_key,
            "stage": "static", "title": title, "points": points, "forces_score": None, "evidence": ev, "suggested_action": action,
        })

    parse_failed = False
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as exc:
        parse_failed = True
        add("STA-PARSE-ERROR", "parse_error", "Python file could not be parsed (EH-6)", 0, exc.lineno, exc.text or code[:120], f"SyntaxError while parsing {filename}: {exc.msg}.", "Inspect file manually; unparseable code is never assumed safe.")
        tree = None

    if tree is not None:
        import_aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for al in node.names:
                    import_aliases[al.asname or al.name.split(".")[0]] = al.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for al in node.names:
                    import_aliases[al.asname or al.name] = f"{mod}.{al.name}" if mod else al.name

        exec_hit = shell_hit = env_hit = False

        def resolve(fn: ast.expr) -> str:
            if isinstance(fn, ast.Name):
                return import_aliases.get(fn.id, fn.id)
            if isinstance(fn, ast.Attribute):
                if isinstance(fn.value, ast.Name):
                    return f"{import_aliases.get(fn.value.id, fn.value.id)}.{fn.attr}"
                if isinstance(fn.value, ast.Call):
                    inner = resolve(fn.value.func)
                    if inner in ("__import__", "importlib.import_module") and fn.value.args and isinstance(fn.value.args[0], ast.Constant):
                        return f"{fn.value.args[0].value}.{fn.attr}"
                return fn.attr
            return ""

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                full_name = resolve(node.func)
                is_exec = full_name in ("eval", "exec", "builtins.eval", "builtins.exec") or (full_name == "compile" and "re.compile" not in import_aliases.values())
                if not is_exec and full_name == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value in ("eval", "exec", "system", "popen"):
                    is_exec = True
                if not is_exec and isinstance(node.func, ast.Subscript) and isinstance(node.func.slice, ast.Constant) and node.func.slice.value in ("eval", "exec"):
                    is_exec = True
                if is_exec and not exec_hit:
                    exec_hit = True
                    add(
                        "STA-DECODED-EXEC" if has_decoded else "STA-DYNAMIC-EXEC", "decoded_exec",
                        f"Dynamic execution of decoded payload ({len(decoded_layers)} layer(s))" if has_decoded else f"Dynamic {full_name or 'exec/eval'} call detected",
                        45, node.lineno, get_line(node.lineno),
                        f"Python AST decoded {len(decoded_layers)} literal layer(s) and detected {full_name or 'dynamic exec'} (FR-14, FR-15)." if has_decoded else f"Python AST detected dynamic execution via {full_name or 'dynamic lookup'}.",
                        "Block package immediately; dynamic execution of obfuscated code is a strong malware indicator.",
                        [f"Layer {d['layer']} ({d['encoding']}): {truncate_snippet(d['decoded'], 180)}" for d in decoded_layers[:3]] if has_decoded else None,
                    )
                if full_name in ("os.system", "os.popen", "os.execv", "os.execl", "os.execvp", "os.execlp", "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call", "pty.spawn", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec") and not shell_hit:
                    shell_hit = True
                    add("STA-SHELL-SPAWN", "unexpected_shell_or_net", f"Process/shell execution via {full_name}()", 30, node.lineno, get_line(node.lineno), f"Static AST detected subprocess/shell invocation: {full_name}.", "Verify why a dependency spawns shell processes.")
                if full_name in ("os.getenv", "os.environ.get", "environ.get") and not env_hit and not _is_official_sdk(ecosystem, package_name):
                    env_hit = True
                    add("STA-ENV-READ", "cred_read_notice", "Environment variable / potential secret read", 0, node.lineno, get_line(node.lineno), f"Python AST detected {full_name}() — queued for canary monitoring.", "Confirm package only reads documented configuration variables.")
            elif isinstance(node, ast.Subscript) and not env_hit and not _is_official_sdk(ecosystem, package_name):
                if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
                    env_hit = True
                    add("STA-ENV-READ", "cred_read_notice", "Environment variable subscript read (os.environ[...])", 0, node.lineno, get_line(node.lineno), "Python AST detected os.environ[...] access.", "Confirm package does not read sensitive tokens.")

    if _recursion == 0 and decoded_layers:
        existing = {f["signal_key"] for f in findings}
        for dl in decoded_layers[:5]:
            if any(kw in dl["decoded"] for kw in ("import ", "os.", "subprocess", "urllib", "http", "eval(", "exec(")):
                for sf in analyze_python_source(dl["decoded"], filename=f"{filename} [layer {dl['layer']} {dl['encoding']}]", package_id=package_id, _decoded_layers=[], _recursion=1, ecosystem=ecosystem, package_name=package_name):
                    if sf["rule_id"] != "STA-PARSE-ERROR" and sf["signal_key"] not in existing:
                        existing.add(sf["signal_key"])
                        sf["id"] = f"STA-{len(findings) + 1:03d}"
                        sf["evidence"]["summary"] = f"Found inside decoded {dl['encoding']} layer {dl['layer']}: {sf['evidence']['summary']}"
                        findings.append(sf)

    combined = code + "\n" + "\n".join(d["decoded"] for d in decoded_layers)
    existing_keys = {f["signal_key"] for f in findings}
    _apply_cross_language_checks(code, combined, filename, package_id, add, existing_keys, ecosystem=ecosystem, package_name=package_name)

    if _CRED_FILE_RE.search(combined) and _URL_RE.search(combined) and "cred_read_and_outbound" not in existing_keys and not _is_official_sdk(ecosystem, package_name):
        cm = _CRED_FILE_RE.search(combined)
        um = _URL_RE.search(combined)
        add("STA-CRED-NET-INDICATOR", "cred_read_and_outbound", f"Credential access ({cm.group(0)}) paired with endpoint", 70, _find_line(lines, cm.group(0)), f"{cm.group(0)} -> {um.group(0)}", "Source or decoded payload references both credentials and an outbound URL.", "Do not install. Inspect endpoint and rotate secrets.")
    elif _URL_RE.search(combined) and "network_endpoint" not in existing_keys and "cred_read_and_outbound" not in existing_keys:
        um = _URL_RE.search(combined)
        add("STA-NETWORK-ENDPOINT", "network_endpoint", "Hardcoded network endpoint detected", 0, _find_line(lines, um.group(0)), um.group(0), f"Hardcoded endpoint {um.group(0)[:80]}.", "Verify the destination domain is expected.")

    if parse_failed:
        for f in findings:
            f["parse_incomplete"] = True
    return findings


def analyze_js_source(
    code: str,
    filename: str = "index.js",
    package_id: str = "snippet",
    *,
    _decoded_layers: list[dict[str, Any]] | None = None,
    ecosystem: str | None = "npm",
    package_name: str | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    stripped = _strip_js_comments(code)
    lines = stripped.splitlines()
    decoded_layers = _decoded_layers if _decoded_layers is not None else decode_literals_recursive(code)
    has_decode = bool(decoded_layers) or bool(_JS_DECODE_HINT_RE.search(stripped))
    counter = 0

    def add(rule_id: str, signal_key: str, title: str, points: int, lineno: int | None, snippet: str, summary: str, action: str, layers: list[str] | None = None):
        nonlocal counter
        counter += 1
        ev: dict[str, Any] = {"summary": summary, "file": filename, "line": lineno, "snippet": truncate_snippet(snippet)}
        if layers:
            ev["decoded_layers"] = layers
        findings.append({
            "id": f"STA-{counter:03d}", "package_id": package_id, "rule_id": rule_id, "signal_key": signal_key,
            "stage": "static", "title": title, "points": points, "forces_score": None, "evidence": ev, "suggested_action": action,
        })

    exec_m = _JS_EXEC_RE.search(stripped)
    if exec_m:
        ln = stripped[: exec_m.start()].count("\n") + 1
        add("STA-DECODED-EXEC" if has_decode else "STA-DYNAMIC-EXEC", "decoded_exec",
            f"Dynamic JavaScript execution ({exec_m.group(0).strip()})" + (f" with {len(decoded_layers)} decoded layer(s)" if decoded_layers else ""),
            45, ln, lines[ln - 1] if 1 <= ln <= len(lines) else exec_m.group(0),
            "Static JS analyzer detected eval()/Function() combined with encoded literal decoding." if has_decode else "Dynamic JS evaluation detected.",
            "Block package immediately and inspect obfuscated payloads.",
            [f"Layer {d['layer']} ({d['encoding']}): {truncate_snippet(d['decoded'], 180)}" for d in decoded_layers[:3]] if decoded_layers else None)

    combined = stripped + "\n" + "\n".join(d["decoded"] for d in decoded_layers)
    sh_m = _JS_SHELL_RE.search(combined)
    if sh_m:
        ln = _find_line(lines, sh_m.group(0).strip())
        add("STA-SHELL-SPAWN", "unexpected_shell_or_net", f"Shell/process spawn pattern ({sh_m.group(0).strip()[:40]})", 30, ln, lines[ln - 1] if (ln and 1 <= ln <= len(lines)) else sh_m.group(0).strip(), "Detected Node.js child_process execution call.", "Confirm process spawning is required.")

    existing_keys = {f["signal_key"] for f in findings}
    _apply_cross_language_checks(code, combined, filename, package_id, add, existing_keys, ecosystem=ecosystem, package_name=package_name)

    if not _is_official_sdk(ecosystem, package_name):
        cred_m = _CRED_FILE_RE.search(combined) or _JS_SENSITIVE_ENV_RE.search(combined)
        url_m = _URL_RE.search(combined) or _JS_NET_CALL_RE.search(combined)
        # Do not flag benign process.env.NODE_ENV checks without sensitive key or network sink
        env_only_node_env = bool(re.search(r"process\.env\.NODE_ENV\b", combined)) and not _CRED_FILE_RE.search(combined) and not re.search(r"AWS_|TOKEN|SECRET|PASSWORD|API_KEY|PKGCAGE_", combined)
        if cred_m and url_m and not env_only_node_env and "cred_read_and_outbound" not in existing_keys:
            add("STA-CRED-NET-INDICATOR", "cred_read_and_outbound", f"Credential/env read ({cred_m.group(0)}) paired with outbound network sink", 70, _find_line(lines, cred_m.group(0)), f"{cred_m.group(0)} -> {url_m.group(0)}", "Source references sensitive secret material and an external endpoint or network call.", "Do not install. Rotate potentially exposed credentials.")
        else:
            if cred_m and not env_only_node_env and "cred_read_notice" not in existing_keys and "cred_read_and_outbound" not in existing_keys:
                add("STA-ENV-READ", "cred_read_notice", "Environment variable / potential credential read", 0, _find_line(lines, cred_m.group(0)), cred_m.group(0), "JavaScript accesses process.env or credential path — queued for canary monitoring.", "Confirm package only reads documented configuration variables.")
            if url_m and "network_endpoint" not in existing_keys and "cred_read_and_outbound" not in existing_keys:
                add("STA-NETWORK-ENDPOINT", "network_endpoint", "Hardcoded network endpoint / outbound call detected", 0, _find_line(lines, url_m.group(0)), url_m.group(0), f"Network call or URL found: {url_m.group(0)[:80]}.", "Verify the destination host is expected.")
    return findings


def analyze_source(
    code: str,
    language: str,
    filename: str = "source",
    package_id: str = "snippet",
    *,
    _decoded_layers: list[dict[str, Any]] | None = None,
    ecosystem: str | None = None,
    package_name: str | None = None,
) -> list[dict[str, Any]]:
    """Unified entry point supporting python, javascript, rust, go, java, ruby, and php."""
    lang = (language or "python").strip().lower()
    if lang in ("python", "py", "python3"):
        return analyze_python_source(code, filename, package_id, _decoded_layers=_decoded_layers, ecosystem=ecosystem or "pypi", package_name=package_name)
    if lang in ("javascript", "js", "node", "typescript", "ts"):
        return analyze_js_source(code, filename, package_id, _decoded_layers=_decoded_layers, ecosystem=ecosystem or "npm", package_name=package_name)

    # Rust, Go, Java, Ruby, PHP
    findings: list[dict[str, Any]] = []
    lines = code.splitlines()
    decoded_layers = _decoded_layers if _decoded_layers is not None else decode_literals_recursive(code)
    combined = code + "\n" + "\n".join(d["decoded"] for d in decoded_layers)
    counter = 0

    def add(rule_id: str, signal_key: str, title: str, points: int, lineno: int | None, snippet: str, summary: str, action: str, layers: list[str] | None = None):
        nonlocal counter
        counter += 1
        ev: dict[str, Any] = {"summary": summary, "file": filename, "line": lineno, "snippet": truncate_snippet(snippet)}
        if layers:
            ev["decoded_layers"] = layers
        findings.append({
            "id": f"STA-{counter:03d}", "package_id": package_id, "rule_id": rule_id, "signal_key": signal_key,
            "stage": "static", "title": title, "points": points, "forces_score": None, "evidence": ev, "suggested_action": action,
        })

    eco_map = {"rust": "cargo", "cargo": "cargo", "go": "go", "golang": "go", "java": "maven", "maven": "maven", "ruby": "rubygems", "rubygems": "rubygems", "php": "composer", "composer": "composer"}
    rule_key = "rust" if lang in ("rust", "cargo") else "go" if lang in ("go", "golang") else "java" if lang in ("java", "maven") else "ruby" if lang in ("ruby", "rubygems") else "php"
    eco = ecosystem or eco_map.get(lang, rule_key)

    existing: set[str] = set()
    for rule_id, sig_key, pts, pat, title, action in _LANG_RULES.get(rule_key, []):
        m = pat.search(combined)
        if m and sig_key not in existing:
            existing.add(sig_key)
            add(rule_id, sig_key, title, pts, _find_line(lines, m.group(0).splitlines()[0][:24]), m.group(0), f"{rule_key.capitalize()} static signature matched: {rule_id}.", action, [f"Layer {d['layer']} ({d['encoding']}): {truncate_snippet(d['decoded'], 180)}" for d in decoded_layers[:3]] if decoded_layers and sig_key == "decoded_exec" else None)

    _apply_cross_language_checks(code, combined, filename, package_id, add, existing, ecosystem=eco, package_name=package_name)
    return findings
