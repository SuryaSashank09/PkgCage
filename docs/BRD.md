# Business Requirements Document (BRD) — PkgCage

## 1. Executive Summary

Modern applications rely on deep trees of open-source npm and PyPI dependencies where a single compromised transitive package can execute arbitrary install-time or import-time code inside developer machines and CI/CD runners. Traditional Software Composition Analysis (SCA) tools match versions against published CVE databases, leaving teams exposed to zero-day malicious releases, typosquatting, dependency confusion, and maintainer account takeovers.

**PkgCage** solves Problem Statement ID 4 (*Automated Open-Source Package Malware and Dependency Attack Detector*) by introducing a zero-CVE, evidence-backed security gate combining static AST inspection, registry reputation intelligence, and canary-trapped container execution.

## 2. Business Objectives

1. **Block zero-day supply chain malware before merge/deployment** without waiting for advisory publication.
2. **Provide actionable forensic evidence** (file, line, decoded payload, dependency path, syscall trace, and leaked canary channel) so engineers can triage or remove malicious dependencies immediately.
3. **Keep false positives low (`<=5%`)** via contextual SDK dampening, reputation-only score caps (`BR-3`), and time-bounded cryptographic allowlists (`BR-6`).
4. **Integrate seamlessly into developer workflows and GitHub Actions CI/CD** using one shared deterministic scoring engine.

## 3. Stakeholders & User Personas

| Persona | Goal |
| --- | --- |
| Application Developer | Scan lockfiles locally before pushing and inspect transitive paths to root |
| DevSecOps / CI Engineer | Enforce automated pass/fail PR gates and archive SBOM/HTML reports |
| Open-Source Maintainer | Catch suspicious dependencies introduced by external PRs |
| Security Reviewer | Audit decoded payloads, `strace` logs, and approve expiring allowlists |

## 4. Success Criteria

- Detection rate `>= 90%` and false positive rate `<= 5%` at High (`60+`) threshold (`PERF-8` — currently `100.0%` / `0.0%` on the 60-case benchmark).
- `100%` of High/Critical findings carry verifiable evidence.
- Zero untrusted package execution on the host (`SEC-1`) and zero telemetry egress (`DR-3`).
