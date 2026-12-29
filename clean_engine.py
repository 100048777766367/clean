"""Bodhi Clean Engine v2.0 — Real Secret, PII, Dangerous-Call & Bytecode Decontamination Scanner.

Scans TARGET_REPO (read-only) for leaked tokens/keys, personal emails, dangerous calls
(`eval`, `exec`, `subprocess(..., shell=True)`), and committed `__pycache__`/`.pyc` artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OWNER = os.environ.get("REPO_OWNER", "100048777766367")
TARGET_REPO = os.environ.get("TARGET_REPO", "retina").strip() or "retina"
LOCAL_TARGET_DIR = os.environ.get("LOCAL_TARGET_DIR", "").strip()
WORK_DIR = Path(os.environ.get("BODHI_WORK_DIR", "/tmp/bodhi_clean"))

SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GITHUB_PAT_CLASSIC", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT_FINE_GRAINED", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OPENAI_OR_API_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

PII_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PERSONAL_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!atlas\.command|bodhi\.node|neuron\.node|swarm\.node|forge\.foundry|cortex\.mesh|metal\.foundry|olfactory\.node|console\.bodhi|storage\.bodhi|distill01\.bodhi|nexusvault\.bodhi|retinaevolved\.bodhi|refinery01\.node|vault03\.node|users\.noreply\.github\.com|example\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

DANGEROUS_CODE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PYTHON_EVAL_CALL", re.compile(r"\beval\s*\(")),
    ("PYTHON_EXEC_CALL", re.compile(r"\bexec\s*\(")),
    ("SUBPROCESS_SHELL_TRUE", re.compile(r"shell\s*=\s*True")),
    ("YAML_UNSAFE_LOAD", re.compile(r"yaml\.load\s*\([^)]*\)")),
)


def acquire_target(target_repo: str) -> tuple[Path, str]:
    if LOCAL_TARGET_DIR and Path(LOCAL_TARGET_DIR).is_dir():
        return Path(LOCAL_TARGET_DIR), "local_dir"
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    dest = WORK_DIR / target_repo
    if not dest.exists():
        url = f"https://github.com/{OWNER}/{target_repo}.git"
        res = subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Unable to clone {url}: {res.stderr.strip()}")
    commit_res = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    return dest, (commit_res.stdout.strip() if commit_res.returncode == 0 else "unknown")


def scan_repository(scan_root: Path) -> dict[str, Any]:
    secret_hits: list[dict[str, Any]] = []
    pii_hits: list[dict[str, Any]] = []
    code_warnings: list[dict[str, Any]] = []
    junk_files: list[str] = []
    files_scanned = 0

    for root, dirnames, filenames in os.walk(scan_root):
        if ".git" in dirnames:
            dirnames.remove(".git")
        rel_dir = os.path.relpath(root, scan_root).replace("\\", "/")
        if "__pycache__" in rel_dir.split("/"):
            for fn in filenames:
                junk_files.append(f"{rel_dir}/{fn}")
            continue

        for fname in sorted(filenames):
            full_path = Path(root) / fname
            rel_path = os.path.relpath(full_path, scan_root).replace("\\", "/")
            if fname.endswith((".pyc", ".pyo", ".DS_Store")):
                junk_files.append(rel_path)
                continue
            try:
                raw = full_path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:1024] or len(raw) > 2_000_000:
                continue
            files_scanned += 1
            text = raw.decode("utf-8", errors="ignore")
            for lno, line in enumerate(text.splitlines(), 1):
                for rule_name, pat in SECRET_RULES:
                    if pat.search(line):
                        secret_hits.append({"file": rel_path, "line": lno, "rule": rule_name})
                for rule_name, pat in PII_RULES:
                    if pat.search(line):
                        pii_hits.append({"file": rel_path, "line": lno, "rule": rule_name})
                if fname.endswith(".py"):
                    for rule_name, pat in DANGEROUS_CODE_RULES:
                        if pat.search(line) and "re.compile" not in line:
                            code_warnings.append({"file": rel_path, "line": lno, "rule": rule_name})

    if secret_hits:
        verdict = "🔴 FAIL_SECRET_LEAK"
    elif pii_hits or code_warnings or junk_files:
        verdict = "🟡 WARN_HYGIENE"
    else:
        verdict = "🟢 PASS_CLEANROOM"

    return {
        "verdict": verdict,
        "files_scanned": files_scanned,
        "secret_leaks_count": len(secret_hits),
        "pii_hits_count": len(pii_hits),
        "code_warnings_count": len(code_warnings),
        "junk_files_count": len(junk_files),
        "secret_hits": secret_hits[:30],
        "pii_hits": pii_hits[:30],
        "code_warnings": code_warnings[:30],
        "junk_files": junk_files[:30],
    }


def main() -> dict[str, Any]:
    scan_root, commit_sha = acquire_target(TARGET_REPO)
    report = scan_repository(scan_root)

    Path("synapses").mkdir(parents=True, exist_ok=True)
    state_file = Path("synapses/state.json")
    prev_epoch = 0
    if state_file.is_file():
        try:
            prev_epoch = int(json.loads(state_file.read_text(encoding="utf-8")).get("generation_epoch", 0))
        except Exception:
            pass
    epoch = prev_epoch + 1
    ts = int(time.time())
    utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cid = hashlib.shake_256(f"clean_v2_{epoch}_{TARGET_REPO}_{report['verdict']}".encode("utf-8")).hexdigest(64)

    report.update({"target_repo": TARGET_REPO, "commit_sha": commit_sha, "epoch": epoch, "updated_utc": utc_str, "quantum_cid": cid})
    Path("synapses/clean_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    state_file.write_text(
        json.dumps({"generation_epoch": epoch, "last_timestamp": ts, "updated_utc": utc_str, "target_repo": TARGET_REPO, "verdict": report["verdict"], "quantum_cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    Path("synapse_forward.json").write_text(
        json.dumps({"contract": "bodhi.clean.v2", "identity": f"{OWNER}/clean", "epoch": epoch, "timestamp": ts, "target_repo": TARGET_REPO, "verdict": report["verdict"], "secret_leaks": report["secret_leaks_count"], "cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    readme = f"""# 🧼 BODHI CLEAN v2.0 — TRẠM QUÉT BẢO MẬT, ZERO-PII & KHỬ KHUẨN MÃ NGUỒN

> **Hợp đồng:** `bodhi.clean.v2` | **Kỷ nguyên:** `#{epoch}` | **Cập nhật:** `{utc_str}` | **Phán quyết:** **{report['verdict']}**
> **Repo kiểm định:** [`{OWNER}/{TARGET_REPO}`](https://github.com/{OWNER}/{TARGET_REPO}) (`@{commit_sha}`)

| Hạng Mục Quét Thực Tế | Số Lượng | Đánh Giá |
| :--- | :---: | :---: |
| **Tệp văn bản đã quét** | `{report['files_scanned']}` | Đã kiểm tra toàn bộ |
| **Rò rỉ Secret / Token / Private Key** | **`{report['secret_leaks_count']}`** | {'🟢 AN TOÀN' if report['secret_leaks_count'] == 0 else '🔴 NGUY HIỂM'} |
| **Rò rỉ PII (Email cá nhân)** | **`{report['pii_hits_count']}`** | {'🟢 ZERO-PII' if report['pii_hits_count'] == 0 else '🟡 CẦN XỬ LÝ'} |
| **Cảnh báo lệnh nguy hiểm (`eval`/`exec`/`shell=True`)** | **`{report['code_warnings_count']}`** | {'🟢 SẠCH' if report['code_warnings_count'] == 0 else '🟡 RÀ SOÁT'} |
| **Rác bytecode (`__pycache__`/`.pyc`)** | **`{report['junk_files_count']}`** | {'🟢 SẠCH' if report['junk_files_count'] == 0 else '🟡 CẦN DỌN'} |
"""
    Path("README.md").write_text(readme, encoding="utf-8", newline="\n")
    print(f"🧼 [CLEAN v2.0] {TARGET_REPO}@{commit_sha}: {report['verdict']} ({report['files_scanned']} files, {report['secret_leaks_count']} secrets, {report['code_warnings_count']} code warnings, {report['junk_files_count']} junk).")
    return report


if __name__ == "__main__":
    main()
