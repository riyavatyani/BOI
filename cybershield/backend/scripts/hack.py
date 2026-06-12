#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hack.py  —  CyberShield APK Malware Analyzer
=============================================
Production-ready standalone script. No Colab, no Jupyter magic.

Usage:
    python hack.py <apk_path> [output_dir] [apk_id]

Arguments:
    apk_path    Path to the .apk file to analyze  (required)
    output_dir  Directory where <apk_id>.pkl is written  (default: current dir)
    apk_id      Unique ID used as the pkl filename stem  (default: apk filename stem)

Node.js calls it as:
    python hack.py uploads/<uuid>.apk reports/ <uuid>

Output:
    • Writes  <output_dir>/<apk_id>.pkl   (pickled report dict)
    • Prints  JSON report to stdout        (read by python-shell in text mode)
    • All progress logs go to stderr       (visible in Node.js console, not parsed)

Exit codes:
    0  success
    1  fatal error (JSON error object on stdout)
"""

# ── stdlib ────────────────────────────────────────────────────────────────────
import sys
import os
import re
import json
import pickle
import shutil
import pathlib
import datetime
import subprocess
import traceback
import xml.etree.ElementTree as ET
from collections import defaultdict

# ── third-party (must be installed: pip install networkx google-generativeai) ─
# FIX #3: networkx is imported into the module namespace inside the try block.
# If the import fails, _NX_OK=False and `nx` is never referenced — the
# BehavioralGraphBuilder guards every nx usage behind `if _NX_OK`, so there
# is no NameError even when the package is absent.
try:
    import networkx as nx
    _NX_OK = True
except ImportError:
    nx = None          # explicit sentinel — prevents NameError on any stray ref
    _NX_OK = False
    print("[WARN] networkx not installed — behavioral graph disabled", file=sys.stderr)

# ─────────────────────────────────────────────────────────────────────────────
# 0.  ARGUMENT PARSING
# ─────────────────────────────────────────────────────────────────────────────

def _parse_args():
    if len(sys.argv) < 2:
        _fatal("Usage: python hack.py <apk_path> [output_dir] [apk_id]")

    apk_path   = pathlib.Path(sys.argv[1]).resolve()
    output_dir = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else pathlib.Path.cwd()
    apk_id     = sys.argv[3] if len(sys.argv) > 3 else apk_path.stem

    if not apk_path.exists():
        _fatal(f"APK not found: {apk_path}")
    if apk_path.suffix.lower() != ".apk":
        _fatal(f"Not an APK file: {apk_path}")

    output_dir.mkdir(parents=True, exist_ok=True)
    return apk_path, output_dir, apk_id


def _fatal(msg: str):
    """Print JSON error to stdout and exit 1."""
    print(json.dumps({"error": msg, "permissions": [], "suspicious_behaviors": [],
                      "network_calls": [], "hardcoded_secrets": [], "certificate_info": {},
                      "behavioral_graph": {"nodes": [], "edges": []},
                      "security_score": 0, "executive_summary": "", "llm_assessment": ""}),
          flush=True)
    sys.exit(1)


def _log(msg: str):
    """Progress log to stderr — not captured by python-shell text mode."""
    print(f"[CyberShield] {msg}", file=sys.stderr, flush=True)


# ─────────────────────────────────────────────────────────────────────────────
# 1.  APKTOOL PIPELINE
# ─────────────────────────────────────────────────────────────────────────────

class ApktoolPipeline:
    """Decodes an APK using apktool and exposes structured artefacts."""

    DANGEROUS_PERMISSIONS = {
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "RECEIVE_MMS",
        "READ_CONTACTS", "WRITE_CONTACTS",
        "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS",
        "RECORD_AUDIO", "CAMERA",
        "READ_PHONE_STATE", "CALL_PHONE", "READ_PHONE_NUMBERS",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
        "GET_ACCOUNTS", "USE_BIOMETRIC", "USE_FINGERPRINT",
        "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
        "BIND_DEVICE_ADMIN", "BIND_ACCESSIBILITY_SERVICE",
        "READ_LOGS", "DISABLE_KEYGUARD", "RECEIVE_BOOT_COMPLETED",
    }

    def __init__(self, apk_path: pathlib.Path,
                 work_dir: pathlib.Path = None):
        self.apk_path  = apk_path
        self.work_dir  = work_dir or (pathlib.Path(os.environ.get("TEMP", "/tmp")) / "cybershield_apktool")
        self.out_dir   = self.work_dir / self.apk_path.stem
        self._decoded  = False

    # ── decode ─────────────────────────────────────────────────────────────

    def decode(self, force: bool = True) -> "ApktoolPipeline":
        if self.out_dir.exists() and not force:
            _log(f"Using cached decode at {self.out_dir}")
            self._decoded = True
            return self

        shutil.rmtree(self.out_dir, ignore_errors=True)
        self.work_dir.mkdir(parents=True, exist_ok=True)

        apktool = shutil.which("apktool") or shutil.which("apktool.bat")
        if not apktool:
            raise RuntimeError(
                "apktool not found on PATH.\n"
                "  Windows: download apktool.bat from https://apktool.org/ and add to PATH\n"
                "  Linux:   sudo apt install apktool\n"
                "  macOS:   brew install apktool"
            )

        cmd = [apktool, "d", "-f", "-o", str(self.out_dir), str(self.apk_path)]
        _log(f"Decoding {self.apk_path.name} with apktool …")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            raise RuntimeError(f"apktool failed (exit {result.returncode}):\n{result.stderr[-2000:]}")

        _log(f"apktool done → {self.out_dir}")
        self._decoded = True
        return self

    def _check(self):
        if not self._decoded:
            raise RuntimeError("Call .decode() first.")

    # ── manifest ───────────────────────────────────────────────────────────

    def parse_manifest(self) -> dict:
        self._check()
        manifest_path = self.out_dir / "AndroidManifest.xml"
        if not manifest_path.exists():
            return {"package": "", "version_name": "", "version_code": "",
                    "permissions": [], "components": {}, "intent_filters": []}

        tree = ET.parse(manifest_path)
        root = tree.getroot()
        NS   = "http://schemas.android.com/apk/res/android"

        def attr(el, name):
            return el.get(f"{{{NS}}}{name}") or el.get(name, "")

        permissions = [attr(el, "name") for el in root.findall(".//uses-permission") if attr(el, "name")]

        components   = {"activities": [], "services": [], "receivers": [], "providers": []}
        intent_filters = []
        for tag in ("activity", "service", "receiver", "provider"):
            bucket = tag + ("ies" if tag == "activity" else "s")
            for el in root.findall(f".//{tag}"):
                name     = attr(el, "name")
                exported = attr(el, "exported")
                components[bucket].append({"name": name, "exported": exported})
                for action in el.findall(".//action"):
                    intent_filters.append({"component": name, "action": attr(action, "name")})

        return {
            "package":        root.get("package", ""),
            "version_name":   attr(root, "versionName"),
            "version_code":   attr(root, "versionCode"),
            "permissions":    permissions,
            "components":     components,
            "intent_filters": intent_filters,
        }

    # ── smali heuristics ───────────────────────────────────────────────────

    def scan_smali(self) -> dict:
        self._check()
        smali_root = self.out_dir / "smali"
        if not smali_root.exists():
            return {"smali_files_scanned": 0, "api_hits": {}, "suspicious_behaviors": []}

        PATTERNS = {
            "reflection":          re.compile(r'invoke.*Ljava/lang/reflect'),
            "dynamic_code_load":   re.compile(r'DexClassLoader|PathClassLoader|InMemoryDexClassLoader'),
            "crypto_weak":         re.compile(r'Ljavax/crypto|MessageDigest'),
            "native_calls":        re.compile(r'System->loadLibrary|Runtime->exec'),
            "sms_ops":             re.compile(r'sendTextMessage|SmsManager'),
            "root_checks":         re.compile(r'"su"|busybox|/system/xbin|/system/bin/su'),
            "obfuscation":         re.compile(r'Lcom/[a-z]{1,2}/[a-z]{1,2}/[a-z]{1,2}[;]'),
            "clipboard_access":    re.compile(r'ClipboardManager|getPrimaryClip'),
            "accessibility_abuse": re.compile(r'AccessibilityService|performGlobalAction'),
            "device_admin":        re.compile(r'DevicePolicyManager|setDeviceAdmin'),
            "c2_http":             re.compile(r'HttpURLConnection|OkHttpClient|Volley'),
            "keylogging":          re.compile(r'KeyEvent|getKeyCode|dispatchKeyEvent'),
            "screen_capture":      re.compile(r'MediaProjection|createVirtualDisplay'),
            "contact_harvest":     re.compile(r'ContactsContract|CONTENT_URI.*contacts'),
        }

        hits        = {k: 0 for k in PATTERNS}
        file_count  = 0
        smali_files_with_hits = defaultdict(list)

        for smali_file in smali_root.rglob("*.smali"):
            file_count += 1
            try:
                text = smali_file.read_text(errors="replace")
            except Exception:
                continue
            for category, pattern in PATTERNS.items():
                found = len(pattern.findall(text))
                if found:
                    hits[category] += found
                    smali_files_with_hits[category].append(smali_file.stem)

        # Convert hits to structured suspicious_behaviors list
        SEVERITY_MAP = {
            "root_checks":         ("critical", "Root escalation attempt detected"),
            "dynamic_code_load":   ("critical", "Dynamic code loading — possible dropper"),
            "sms_ops":             ("high",     "SMS API calls — potential exfiltration"),
            "accessibility_abuse": ("high",     "Accessibility Service abuse detected"),
            "device_admin":        ("high",     "Device Admin API — ransomware/lock indicator"),
            "screen_capture":      ("high",     "Screen capture / media projection API"),
            "keylogging":          ("high",     "Keylogging API usage"),
            "contact_harvest":     ("medium",   "Contact harvesting via ContentResolver"),
            "clipboard_access":    ("medium",   "Clipboard monitoring"),
            "reflection":          ("medium",   "Java reflection — obfuscated calls"),
            "crypto_weak":         ("medium",   "Weak cryptography (MD5/ECB cipher)"),
            "obfuscation":         ("medium",   "Heavy obfuscation detected (short pkg names)"),
            "native_calls":        ("medium",   "Native library / shell execution"),
            "c2_http":             ("low",      "HTTP networking library usage"),
        }

        behaviors = []
        for cat, count in hits.items():
            if count > 0:
                severity, desc = SEVERITY_MAP.get(cat, ("low", cat))
                behaviors.append({
                    "type":        cat,
                    "description": f"{desc} ({count} occurrence{'s' if count > 1 else ''})",
                    "severity":    severity,
                    "count":       count,
                })

        # Sort by severity
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        behaviors.sort(key=lambda b: order.get(b["severity"], 4))

        return {
            "smali_files_scanned": file_count,
            "api_hits":            hits,
            "suspicious_behaviors": behaviors,
        }

    # ── string extraction ──────────────────────────────────────────────────

    def extract_strings(self) -> dict:
        self._check()
        URL_RE    = re.compile(r'https?://[^\s"\'<>]{6,}')
        IP_RE     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        SECRET_RE = {
            "AWS_ACCESS_KEY":   re.compile(r'AKIA[0-9A-Z]{16}'),
            "AWS_SECRET_KEY":   re.compile(r'aws[_\-]?secret[_\-]?(?:access[_\-]?)?key\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})', re.I),
            "GENERIC_API_KEY":  re.compile(r'(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})', re.I),
            "FIREBASE_URL":     re.compile(r'https://[a-z0-9-]+\.firebaseio\.com'),
            "GOOGLE_OAUTH":     re.compile(r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'),
            "PRIVATE_KEY_BLOB": re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
            "JWT_TOKEN":        re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}'),
            "SLACK_TOKEN":      re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}'),
            "STRIPE_KEY":       re.compile(r'(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{24,}'),
            "GITHUB_TOKEN":     re.compile(r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}'),
            "HARDCODED_PASS":   re.compile(r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{6,})', re.I),
        }

        urls, ips = set(), set()
        secrets   = []

        sources = []
        res_dir  = self.out_dir / "res"
        if res_dir.exists():
            sources += list(res_dir.rglob("*.xml"))
        smali_dir = self.out_dir / "smali"
        if smali_dir.exists():
            sources += list(smali_dir.rglob("*.smali"))
        assets_dir = self.out_dir / "assets"
        if assets_dir.exists():
            sources += [f for f in assets_dir.rglob("*") if f.is_file() and f.stat().st_size < 500_000]

        for f in sources:
            try:
                text = f.read_text(errors="replace")
            except Exception:
                continue
            urls.update(URL_RE.findall(text))
            ips.update(IP_RE.findall(text))
            for stype, pattern in SECRET_RE.items():
                for match in pattern.finditer(text):
                    val = match.group(1) if match.lastindex else match.group(0)
                    secrets.append({
                        "type":     stype,
                        "value":    val[:80] + ("…" if len(val) > 80 else ""),
                        "location": str(f.relative_to(self.out_dir)),
                    })

        # Deduplicate secrets
        seen = set()
        unique_secrets = []
        for s in secrets:
            key = (s["type"], s["value"][:30])
            if key not in seen:
                seen.add(key)
                unique_secrets.append(s)

        private_prefixes = ("192.168.", "10.", "172.16.", "172.17.", "172.18.",
                            "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                            "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                            "172.29.", "172.30.", "172.31.", "127.", "0.0.0.0")
        public_ips = sorted({ip for ip in ips if not any(ip.startswith(p) for p in private_prefixes)})

        return {
            "urls":              sorted(urls),
            "external_ips":      public_ips,
            "hardcoded_secrets": unique_secrets,
        }

    # ── certificate extraction ──────────────────────────────────────────────

    def extract_certificate(self) -> dict:
        """Extract signing certificate info from META-INF or apktool output."""
        self._check()

        # Look for .RSA / .DSA / .EC files in META-INF
        meta_inf = self.out_dir / "original" / "META-INF"
        cert_files = []
        if meta_inf.exists():
            cert_files = list(meta_inf.glob("*.RSA")) + list(meta_inf.glob("*.DSA")) + list(meta_inf.glob("*.EC"))

        cert_info = {
            "issuer":      "Unknown",
            "subject":     "Unknown",
            "valid_from":  "Unknown",
            "valid_to":    "Unknown",
            "fingerprint": "Unknown",
            "sign_alg":    "Unknown",
            "self_signed": False,
            "issues":      [],
        }

        # Try keytool if available
        if cert_files:
            keytool = shutil.which("keytool")
            if keytool:
                try:
                    result = subprocess.run(
                        [keytool, "-printcert", "-file", str(cert_files[0])],
                        capture_output=True, text=True, timeout=30
                    )
                    output = result.stdout
                    def _extract(pattern, text):
                        m = re.search(pattern, text, re.IGNORECASE)
                        return m.group(1).strip() if m else "Unknown"

                    cert_info["issuer"]      = _extract(r'Issuer:\s*(.+)', output)
                    cert_info["subject"]     = _extract(r'Owner:\s*(.+)', output)
                    cert_info["valid_from"]  = _extract(r'Valid from:\s*(.+?)(?:\s+until)', output)
                    cert_info["valid_to"]    = _extract(r'until:\s*(.+)', output)
                    cert_info["fingerprint"] = _extract(r'SHA1:\s*(.+)', output)
                    cert_info["sign_alg"]    = _extract(r'Signature algorithm name:\s*(.+)', output)
                    cert_info["self_signed"] = cert_info["issuer"] == cert_info["subject"]
                except Exception:
                    pass

        # Flag issues
        if cert_info["sign_alg"] and "SHA1" in cert_info["sign_alg"].upper():
            cert_info["issues"].append("Weak signature algorithm: SHA1withRSA (deprecated)")
        if cert_info["self_signed"]:
            cert_info["issues"].append("Self-signed certificate — not trusted by default")
        if "DEBUG" in str(cert_info.get("subject", "")).upper():
            cert_info["issues"].append("Debug certificate detected — not for production")

        return cert_info


# ─────────────────────────────────────────────────────────────────────────────
# 2.  BEHAVIORAL GRAPH BUILDER
# ─────────────────────────────────────────────────────────────────────────────

class BehavioralGraphBuilder:
    """
    Builds a directed graph from static smali analysis results.
    When MobSF data is available it enriches the graph with dynamic events.
    Falls back gracefully if networkx is not installed.
    """

    API_TO_EDGE = {
        "dynamic_code_load":   "DYNAMIC_CODE",
        "sms_ops":             "SMS_EXFIL",
        "root_checks":         "ROOT_ATTEMPT",
        "crypto_weak":         "CRYPTO_WEAK",
        "native_calls":        "NATIVE_EXEC",
        "contact_harvest":     "DATA_EXFIL",
        "screen_capture":      "SCREEN_CAPTURE",
        "keylogging":          "KEYLOGGING",
        "accessibility_abuse": "ACCESSIBILITY_ABUSE",
        "c2_http":             "NETWORK_HTTP",
    }

    def __init__(self):
        # FIX #3: nx may be None when networkx is not installed.
        # We only call nx.DiGraph() when _NX_OK is True, so the module-level
        # `nx = None` sentinel never triggers here.
        self.G = nx.DiGraph() if _NX_OK else None

    def build_from_smali(self, smali_results: dict,
                         package_name: str = "com.app") -> "BehavioralGraphBuilder":
        if not _NX_OK:
            return self

        behaviors = smali_results.get("suspicious_behaviors", [])
        api_hits  = smali_results.get("api_hits", {})

        app_node = package_name or "APP"
        self.G.add_node(app_node, node_type="app")

        for behavior in behaviors:
            btype  = behavior["type"]
            etype  = self.API_TO_EDGE.get(btype, "SUSPICIOUS")
            target = f"[{btype.upper()}]"
            self.G.add_edge(app_node, target, edge_type=etype,
                            severity=behavior["severity"],
                            count=behavior.get("count", 1))

        return self

    def add_network_calls(self, network_calls: list) -> "BehavioralGraphBuilder":
        if not _NX_OK or not network_calls:
            return self
        for call in network_calls:
            dest  = call.get("url") or call.get("dest_ip", "unknown")
            proto = call.get("protocol", "HTTP").upper()
            etype = "NETWORK_HTTPS" if proto == "HTTPS" else "NETWORK_HTTP"
            self.G.add_edge("[APP]", dest, edge_type=etype)
        return self

    def to_dict(self) -> dict:
        if not _NX_OK or self.G is None:
            return {"nodes": [], "edges": []}

        nodes = [
            {"id": str(n), "label": str(n), **self.G.nodes[n]}
            for n in self.G.nodes()
        ]
        edges = [
            {"source": str(u), "target": str(v), **d}
            for u, v, d in self.G.edges(data=True)
        ]
        return {"nodes": nodes, "edges": edges}


# ─────────────────────────────────────────────────────────────────────────────
# 3.  RISK SCORER
# ─────────────────────────────────────────────────────────────────────────────

PERMISSION_SCORES = {
    "BIND_DEVICE_ADMIN": 18, "BIND_ACCESSIBILITY_SERVICE": 15,
    "REQUEST_INSTALL_PACKAGES": 12, "READ_SMS": 12, "SEND_SMS": 12,
    "RECEIVE_SMS": 10, "RECORD_AUDIO": 10, "READ_CALL_LOG": 9,
    "CALL_PHONE": 9, "READ_PHONE_STATE": 8, "PROCESS_OUTGOING_CALLS": 8,
    "ACCESS_FINE_LOCATION": 7, "READ_CONTACTS": 7, "SYSTEM_ALERT_WINDOW": 8,
    "GET_ACCOUNTS": 7, "ACCESS_COARSE_LOCATION": 5, "WRITE_CONTACTS": 5,
    "CAMERA": 5, "READ_EXTERNAL_STORAGE": 4, "WRITE_EXTERNAL_STORAGE": 4,
    "READ_LOGS": 8, "DISABLE_KEYGUARD": 8, "RECEIVE_BOOT_COMPLETED": 4,
}

BEHAVIOR_SCORES = {
    "critical": 20, "high": 12, "medium": 6, "low": 2,
}

SECRET_SCORES = {
    "AWS_ACCESS_KEY": 10, "AWS_SECRET_KEY": 10, "PRIVATE_KEY_BLOB": 10,
    "STRIPE_KEY": 8, "GITHUB_TOKEN": 7, "SLACK_TOKEN": 6,
    "GOOGLE_OAUTH": 6, "GENERIC_API_KEY": 5, "FIREBASE_URL": 4,
    "JWT_TOKEN": 4, "HARDCODED_PASS": 5,
}

CERT_ISSUE_SCORE = 5


def calculate_risk_score(permissions: list, behaviors: list,
                          secrets: list, cert_issues: list) -> int:
    score = 0

    # Permissions
    for perm in permissions:
        pname = perm if isinstance(perm, str) else perm.get("name", "")
        for key, pts in PERMISSION_SCORES.items():
            if key in pname.upper():
                score += pts
                break

    # Behaviors
    for b in behaviors:
        severity = b.get("severity", "low") if isinstance(b, dict) else "low"
        score += BEHAVIOR_SCORES.get(severity, 2)

    # Secrets
    for s in secrets:
        stype = s.get("type", "") if isinstance(s, dict) else ""
        score += SECRET_SCORES.get(stype, 3)

    # Certificate issues
    score += len(cert_issues) * CERT_ISSUE_SCORE

    return min(round(score), 100)


# ─────────────────────────────────────────────────────────────────────────────
# 4.  GEMINI LLM ASSESSMENT  (optional)
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """
You are CyberShield, an expert Android security analyst.
You will receive a structured risk profile of an Android APK.
Your task:
1. Identify the top 5 most critical security findings.
2. Assign an overall risk level: CRITICAL / HIGH / MEDIUM / LOW.
3. For each finding, explain the attack vector and real-world impact.
4. Suggest concrete remediation steps.
5. Provide a one-paragraph executive summary for a non-technical stakeholder.
Be concise, structured, and actionable.
""".strip()


def run_llm_assessment(profile_text: str, api_key: str) -> str:
    """Run Gemini 2.0 Flash assessment. Returns empty string on failure."""
    try:
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        model    = genai.GenerativeModel("gemini-2.0-flash-001",
                                          system_instruction=SYSTEM_PROMPT)
        response = model.generate_content(
            f"Please analyse the following APK risk profile:\n\n```\n{profile_text}\n```",
            generation_config={"max_output_tokens": 2048, "temperature": 0.2},
        )
        return response.text
    except ImportError:
        _log("google-generativeai not installed — skipping LLM assessment")
        return ""
    except Exception as e:
        _log(f"LLM assessment failed: {e}")
        return ""


def build_llm_profile(package_name: str, score: int, permissions: list,
                       behaviors: list, secrets: list, urls: list,
                       cert_info: dict) -> str:
    """Build the compact text profile sent to Gemini."""
    # FIX #1: The original code tried to filter dangerous permissions by comparing
    # the permission dict/string value itself against a mixed tuple of
    # ("dangerous", *DANGEROUS_PERMISSIONS). This had two failure modes:
    #
    #   a) When p is a dict, p.get("severity","") returns "dangerous"/"normal".
    #      "normal" never matched, but "dangerous" would match the literal string
    #      "dangerous" in the tuple — so that path accidentally worked, but only
    #      by coincidence, not by design, and is confusing/fragile.
    #
    #   b) When p is a string (full permission name like
    #      "android.permission.CAMERA"), the check tested whether that full string
    #      was a member of the tuple — it would never match the short names like
    #      "CAMERA", so the entire filter returned empty for string-typed lists.
    #
    # Fix: permissions at this point in the pipeline are always dicts (assembled
    # in section 5.3 of main()). We simply check p.get("severity") == "dangerous".
    dangerous = [
        p.get("name", "") if isinstance(p, dict) else p
        for p in permissions
        if (p.get("severity", "") if isinstance(p, dict) else
            any(d in p.upper() for d in ApktoolPipeline.DANGEROUS_PERMISSIONS)) == "dangerous"
    ]

    lines = [
        "=== CYBERSHIELD RISK PROFILE ===",
        f"Package       : {package_name}",
        f"Risk Score    : {score}/100",
        "",
        "── DANGEROUS PERMISSIONS ─────────────────────────",
    ] + [f"  • {p}" for p in dangerous[:20]] + [
        "",
        "── SUSPICIOUS BEHAVIORS ──────────────────────────",
    ] + [f"  [{b.get('severity','?').upper()}] {b.get('description','')}" for b in behaviors[:15]] + [
        "",
        "── HARDCODED SECRETS ─────────────────────────────",
    ] + [f"  [{s.get('type','?')}] in {s.get('location','?')}" for s in secrets[:10]] + [
        "",
        "── EXTERNAL URLS (sample) ────────────────────────",
    ] + [f"  {u}" for u in urls[:10]] + [
        "",
        "── CERTIFICATE ───────────────────────────────────",
        f"  Algorithm  : {cert_info.get('sign_alg','?')}",
        f"  Self-signed: {cert_info.get('self_signed','?')}",
        f"  Issues     : {'; '.join(cert_info.get('issues',[]) or ['none'])}",
    ]
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# 5.  MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    apk_path, output_dir, apk_id = _parse_args()

    _log(f"Starting analysis: {apk_path.name}  (id={apk_id})")

    # ── 5.1  apktool decode ───────────────────────────────────────────────────
    work_dir = pathlib.Path(os.environ.get("TEMP", "/tmp")) / "cybershield_apktool"
    pipeline = ApktoolPipeline(apk_path, work_dir=work_dir)

    try:
        pipeline.decode(force=True)
    except RuntimeError as e:
        _log(f"apktool error: {e}")
        # Produce a partial report without decoded artefacts
        _emit_partial_report(apk_path, apk_id, output_dir, str(e))
        return

    # ── 5.2  Static analysis ─────────────────────────────────────────────────
    _log("Parsing AndroidManifest.xml …")
    manifest = pipeline.parse_manifest()

    _log("Scanning smali bytecode …")
    smali = pipeline.scan_smali()

    _log("Extracting strings & secrets …")
    strings = pipeline.extract_strings()

    _log("Extracting certificate info …")
    cert_info = pipeline.extract_certificate()

    # ── 5.3  Build permission list with severity tags ────────────────────────
    raw_perms = manifest.get("permissions", [])
    permissions = []
    for pname in raw_perms:
        short = pname.split(".")[-1].upper()
        is_dangerous = any(d in short for d in ApktoolPipeline.DANGEROUS_PERMISSIONS)
        permissions.append({
            "name":        pname,
            "severity":    "dangerous" if is_dangerous else "normal",
            "description": "",
        })

    # ── 5.4  Network calls from extracted URLs ────────────────────────────────
    network_calls = []
    for url in strings.get("urls", []):
        proto    = "HTTPS" if url.startswith("https") else "HTTP"
        c2_hints = ("45.", "185.", "91.", "194.", "onion", "ngrok", "pastebin")
        suspicious = any(h in url for h in c2_hints) or proto == "HTTP"
        network_calls.append({"url": url, "protocol": proto, "suspicious": suspicious})

    for ip in strings.get("external_ips", []):
        network_calls.append({"url": ip, "protocol": "TCP", "suspicious": True})

    # ── 5.5  Behavioral graph ────────────────────────────────────────────────
    _log("Building behavioral graph …")
    graph_builder = BehavioralGraphBuilder()
    graph_builder.build_from_smali(smali, manifest.get("package", "com.app"))
    graph_builder.add_network_calls(network_calls[:20])
    behavioral_graph = graph_builder.to_dict()

    # ── 5.6  Risk score ──────────────────────────────────────────────────────
    behaviors      = smali.get("suspicious_behaviors", [])
    secrets        = strings.get("hardcoded_secrets", [])
    risk_score     = calculate_risk_score(permissions, behaviors, secrets, cert_info.get("issues", []))

    # ── 5.7  LLM assessment ───────────────────────────────────────────────────
    # FIX #4: Only read GEMINI_API_KEY. Never fall back to ANTHROPIC_API_KEY
    # because that key is for Anthropic's API, not Google's, and passing it to
    # genai.configure() causes a silent or cryptic authentication failure.
    gemini_key = os.environ.get("GEMINI_API_KEY", "")
    llm_text   = ""
    if gemini_key:
        _log("Running Gemini AI assessment …")
        profile_text = build_llm_profile(
            manifest.get("package", "unknown"), risk_score,
            permissions, behaviors, secrets,
            strings.get("urls", []), cert_info,
        )
        llm_text = run_llm_assessment(profile_text, gemini_key)
    else:
        _log("GEMINI_API_KEY not set — skipping LLM assessment")

    # ── 5.8  Executive summary (rule-based fallback) ──────────────────────────
    def _make_summary(pkg, score, perms, behav, secs):
        n_dangerous  = sum(1 for p in perms if p.get("severity") == "dangerous")
        n_critical_b = sum(1 for b in behav if b.get("severity") == "critical")
        label = ("CRITICAL" if score > 80 else "HIGH" if score > 60
                  else "MEDIUM" if score > 30 else "LOW")
        return (
            f"Analysis of '{pkg}' yielded a risk score of {score}/100 ({label}). "
            f"The application requests {len(perms)} permissions including {n_dangerous} dangerous ones. "
            f"{len(behav)} suspicious behaviors were detected"
            + (f", including {n_critical_b} critical severity indicators" if n_critical_b else "")
            + f". {len(secs)} hardcoded secret{'s' if len(secs) != 1 else ''} "
            f"were found in the source. "
            + ("Immediate remediation is strongly recommended." if score > 60
               else "Review flagged items before production deployment.")
        )

    executive_summary = llm_text.split("\n\n")[0] if llm_text else _make_summary(
        manifest.get("package", apk_path.name), risk_score,
        permissions, behaviors, secrets,
    )

    # ── 5.9  Assemble final report ────────────────────────────────────────────
    report = {
        # ── Required contract keys (consumed by Node.js / pkl_reader.py) ──
        "permissions":        permissions,
        "suspicious_behaviors": behaviors,
        "network_calls":      network_calls,
        "hardcoded_secrets":  secrets,
        "certificate_info":   cert_info,
        "behavioral_graph":   behavioral_graph,
        "security_score":     risk_score,
        "executive_summary":  executive_summary,
        "llm_assessment":     llm_text,

        # ── Extra fields consumed by the frontend ──────────────────────────
        "package_name":       manifest.get("package", ""),
        "version_name":       manifest.get("version_name", ""),
        "version_code":       manifest.get("version_code", ""),
        "apk_filename":       apk_path.name,
        "cvss_score":         round(risk_score / 10, 1),
        "apis":               [{"name": k, "count": v, "risk": "high" if v > 5 else "medium"}
                               for k, v in smali.get("api_hits", {}).items() if v > 0],
        "urls":               strings.get("urls", []),
        "external_ips":       strings.get("external_ips", []),
        "intent_filters":     manifest.get("intent_filters", []),
        "components":         manifest.get("components", {}),
        "smali_stats": {
            "files_scanned": smali.get("smali_files_scanned", 0),
            "api_hits":      smali.get("api_hits", {}),
        },
        "recommendations":    _build_recommendations(permissions, behaviors, secrets, cert_info),
        "cybershield_version": "3.0.1",
        "generated_at":       datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "apk_path":           str(apk_path),
    }

    # ── 5.10  Persist pickle ────────────────────────────────────────────────
    pkl_path = output_dir / f"{apk_id}.pkl"
    with open(pkl_path, "wb") as fh:
        pickle.dump(report, fh, protocol=pickle.HIGHEST_PROTOCOL)
    _log(f"Pickle saved → {pkl_path}")

    # ── 5.11  Emit JSON to stdout (consumed by python-shell) ─────────────────
    print(json.dumps(report, default=str, ensure_ascii=False), flush=True)
    _log("Analysis complete.")


# ─────────────────────────────────────────────────────────────────────────────
# 6.  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _build_recommendations(permissions, behaviors, secrets, cert_info) -> list:
    recs = []
    dangerous = [p for p in permissions if p.get("severity") == "dangerous"]
    if dangerous:
        recs.append(f"Remove or justify {len(dangerous)} dangerous permission(s) — "
                    f"especially: {', '.join(p['name'].split('.')[-1] for p in dangerous[:3])}")
    if any(b.get("severity") == "critical" for b in behaviors):
        recs.append("Immediately investigate critical behaviors: root escalation / dropper / SMS exfil.")
    if secrets:
        recs.append("Remove all hardcoded credentials. Use Android Keystore or environment-injected secrets.")
        recs.append("Rotate any leaked keys/tokens immediately.")
    if cert_info.get("self_signed"):
        recs.append("Replace self-signed certificate with a CA-signed certificate for production.")
    if any("SHA1" in i for i in cert_info.get("issues", [])):
        recs.append("Upgrade signing algorithm from SHA1withRSA to SHA256withRSA or higher.")
    recs += [
        "Enable ProGuard / R8 code shrinking and obfuscation.",
        "Implement certificate pinning to prevent MITM attacks.",
        "Use Android SafetyNet / Play Integrity API for device attestation.",
        "Audit all third-party SDKs against a current CVE database.",
        "Set android:exported=false on all unexported components.",
        "Encrypt sensitive data at rest using Android Keystore.",
    ]
    return recs[:12]


def _emit_partial_report(apk_path, apk_id, output_dir, error_msg):
    """Emit a minimal valid report when apktool fails."""
    # FIX #2: Ensure output_dir exists before attempting to write the pickle.
    # _parse_args() normally creates it, but _emit_partial_report can also be
    # called from the top-level __main__ exception handler where output_dir may
    # be a raw Path("." ) that was never mkdir'd.
    output_dir = pathlib.Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "permissions": [], "suspicious_behaviors": [],
        "network_calls": [], "hardcoded_secrets": [],
        "certificate_info": {"issues": []},
        "behavioral_graph": {"nodes": [], "edges": []},
        "security_score": 0,
        "executive_summary": f"Analysis failed: {error_msg}",
        "llm_assessment": "",
        "package_name": apk_path.stem,
        "apk_filename": apk_path.name,
        "error": error_msg,
        "cybershield_version": "3.0.1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    pkl_path = output_dir / f"{apk_id}.pkl"
    with open(pkl_path, "wb") as fh:
        pickle.dump(report, fh)
    print(json.dumps(report, default=str), flush=True)


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        _log(f"Unhandled exception: {exc}")
        _log(traceback.format_exc())
        _emit_partial_report(
            pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("unknown.apk"),
            sys.argv[3] if len(sys.argv) > 3 else "unknown",
            pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path("."),
            str(exc),
        )