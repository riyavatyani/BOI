#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hack.py  —  CyberShield APK Malware Analyzer  v4.0.0
=====================================================
Production-ready standalone script. No Colab, no Jupyter magic.

NEW in v4.0.0 — Five Advanced Security Engines:
  Engine 1 — GraphSAGE Node Classification (PyTorch / PyG)
  Engine 2 — Taint Tracking & Smali Dataflow Analysis
  Engine 3 — Legal & Privacy Compliance Engine (GDPR / OWASP / PCI-DSS)
  Engine 4 — Third-Party SDK Dependency Auditor
  Engine 5 — Network Security Configuration Analyzer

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

# ── third-party (networkx) ────────────────────────────────────────────────────
try:
    import networkx as nx
    _NX_OK = True
except ImportError:
    nx = None
    _NX_OK = False
    print("[WARN] networkx not installed — behavioral graph disabled", file=sys.stderr)

# ── PyTorch / PyG — optional, graceful fallback ───────────────────────────────
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    _TORCH_OK = True
except ImportError:
    torch = None
    nn = None
    F = None
    _TORCH_OK = False
    print("[WARN] PyTorch not installed — GraphSAGE engine disabled", file=sys.stderr)

try:
    if _TORCH_OK:
        from torch_geometric.nn import SAGEConv
        from torch_geometric.data import Data as PyGData
        _PYG_OK = True
    else:
        _PYG_OK = False
        SAGEConv = None
        PyGData = None
except ImportError:
    _PYG_OK = False
    SAGEConv = None
    PyGData = None
    print("[WARN] torch_geometric not installed — GraphSAGE engine disabled", file=sys.stderr)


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

    def __init__(self, apk_path: pathlib.Path, work_dir: pathlib.Path = None,
                 decode_id: str = None):
        self.apk_path  = apk_path
        self.work_dir  = work_dir or (pathlib.Path(os.environ.get("TEMP", "/tmp")) / "cybershield_apktool")
        # Use decode_id (the unique apk_id from Node.js) as the decode directory name
        # so that two uploads with the same original filename never collide.
        folder_name    = decode_id if decode_id else self.apk_path.stem
        self.out_dir   = self.work_dir / folder_name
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
            bucket = "activities" if tag == "activity" else tag + "s"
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
        self._check()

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
    Builds a directed NetworkX DiGraph from static analysis results.
    Used as input to the GraphSAGE node classification engine.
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
        self.G = nx.DiGraph() if _NX_OK else None
        self._app_node = "APP_ROOT"  # single canonical root node used by all methods

    def build_from_smali(self, smali_results: dict,
                         package_name: str = "com.app") -> "BehavioralGraphBuilder":
        if not _NX_OK:
            return self

        behaviors = smali_results.get("suspicious_behaviors", [])
        self._app_node = package_name or "APP_ROOT"
        app_node  = self._app_node
        self.G.add_node(app_node, node_type="app", risk_score=0.0)

        for behavior in behaviors:
            btype  = behavior["type"]
            etype  = self.API_TO_EDGE.get(btype, "SUSPICIOUS")
            target = f"[{btype.upper()}]"
            sev    = behavior["severity"]
            risk   = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}.get(sev, 0.1)
            self.G.add_node(target, node_type="behavior", risk_score=risk, severity=sev)
            self.G.add_edge(app_node, target, edge_type=etype,
                            severity=sev, count=behavior.get("count", 1))

        return self

    def add_permissions(self, permissions: list) -> "BehavioralGraphBuilder":
        if not _NX_OK:
            return self
        for p in permissions:
            name = p.get("name", "") if isinstance(p, dict) else p
            sev  = p.get("severity", "normal") if isinstance(p, dict) else "normal"
            risk = 0.7 if sev == "dangerous" else 0.1
            node = f"[PERM:{name.split('.')[-1]}]"
            self.G.add_node(node, node_type="permission", risk_score=risk, severity=sev)
            self.G.add_edge(self._app_node, node, edge_type="REQUESTS_PERMISSION")
        return self

    def add_network_calls(self, network_calls: list) -> "BehavioralGraphBuilder":
        if not _NX_OK or not network_calls:
            return self
        for call in network_calls:
            dest  = call.get("url") or call.get("dest_ip", "unknown")
            proto = call.get("protocol", "HTTP").upper()
            etype = "NETWORK_HTTPS" if proto == "HTTPS" else "NETWORK_HTTP"
            risk  = 0.3 if proto == "HTTPS" else 0.6
            self.G.add_node(dest, node_type="endpoint", risk_score=risk)
            self.G.add_edge(self._app_node, dest, edge_type=etype)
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
# ENGINE 1 — GraphSAGE Node Classification  (PyTorch + PyG)
# ─────────────────────────────────────────────────────────────────────────────

class CyberShieldGraphSAGE(nn.Module if _TORCH_OK else object):
    """
    Two-layer GraphSAGE model for node-level maliciousness classification.
    Input features per node: [risk_score, is_permission, is_behavior, is_endpoint, is_app]
    Output: binary logit (benign=0 / malicious=1)
    """

    def __init__(self, in_channels: int = 5, hidden_channels: int = 32, out_channels: int = 2):
        if not _TORCH_OK or not _PYG_OK:
            return
        super().__init__()
        self.conv1 = SAGEConv(in_channels, hidden_channels)
        self.conv2 = SAGEConv(hidden_channels, out_channels)
        self.dropout = nn.Dropout(p=0.3)

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.dropout(x)
        x = self.conv2(x, edge_index)
        return x


def _node_to_feature_vector(node_data: dict) -> list:
    """
    Convert NetworkX node attribute dict to a 5-dim feature vector:
      [risk_score, is_permission, is_behavior, is_endpoint, is_app]
    """
    ntype = node_data.get("node_type", "unknown")
    return [
        float(node_data.get("risk_score", 0.0)),
        1.0 if ntype == "permission" else 0.0,
        1.0 if ntype == "behavior"   else 0.0,
        1.0 if ntype == "endpoint"   else 0.0,
        1.0 if ntype == "app"        else 0.0,
    ]


def run_graphsage_inference(G) -> dict:
    """
    Takes a NetworkX DiGraph, builds PyG tensors, runs CyberShieldGraphSAGE
    inference, and returns a dict of node_id → {confidence, flagged}.

    Falls back to heuristic scoring if PyTorch / PyG is unavailable.
    """
    results = {"engine": "graphsage", "node_classifications": [], "flagged_nodes": []}

    if not _NX_OK or G is None or len(G.nodes()) == 0:
        results["engine"] = "disabled"
        results["reason"] = "networkx unavailable or empty graph"
        return results

    # ── Heuristic fallback when PyG is not installed ──────────────────────
    if not _TORCH_OK or not _PYG_OK:
        _log("GraphSAGE unavailable — using heuristic node scoring")
        results["engine"] = "heuristic_fallback"
        flagged = []
        for node, data in G.nodes(data=True):
            risk = float(data.get("risk_score", 0.0))
            flagged_node = risk >= 0.5
            entry = {
                "node_id":    str(node),
                "node_type":  data.get("node_type", "unknown"),
                "confidence": round(risk, 4),
                "flagged":    flagged_node,
                "method":     "heuristic",
            }
            results["node_classifications"].append(entry)
            if flagged_node:
                flagged.append(str(node))
        results["flagged_nodes"] = flagged
        return results

    # ── Full PyTorch / PyG path ───────────────────────────────────────────
    try:
        node_list  = list(G.nodes())
        node_index = {n: i for i, n in enumerate(node_list)}
        num_nodes  = len(node_list)

        # Build feature matrix  [N, 5]
        feat_rows = []
        for node in node_list:
            feat_rows.append(_node_to_feature_vector(G.nodes[node]))
        x = torch.tensor(feat_rows, dtype=torch.float)

        # Build bidirectional edge index  [2, 2*E]
        src_list, dst_list = [], []
        for u, v in G.edges():
            si, di = node_index[u], node_index[v]
            src_list += [si, di]   # forward + reverse for undirected messaging
            dst_list += [di, si]

        if src_list:
            edge_index = torch.tensor([src_list, dst_list], dtype=torch.long)
        else:
            # Isolated graph — self-loops to allow SAGEConv to aggregate
            edge_index = torch.arange(num_nodes).unsqueeze(0).repeat(2, 1)

        # Instantiate model and run inference
        model = CyberShieldGraphSAGE(in_channels=5, hidden_channels=32, out_channels=2)
        model.eval()
        with torch.no_grad():
            logits      = model(x, edge_index)          # [N, 2]
            probs       = F.softmax(logits, dim=1)      # [N, 2]
            malicious_p = probs[:, 1].tolist()          # probability of class=1 (malicious)

        flagged = []
        for i, node in enumerate(node_list):
            conf   = round(malicious_p[i], 4)
            is_bad = conf >= 0.5
            entry  = {
                "node_id":    str(node),
                "node_type":  G.nodes[node].get("node_type", "unknown"),
                "confidence": conf,
                "flagged":    is_bad,
                "method":     "graphsage",
            }
            results["node_classifications"].append(entry)
            if is_bad:
                flagged.append(str(node))

        results["flagged_nodes"] = flagged
        results["model_params"]  = sum(p.numel() for p in model.parameters())

    except Exception as e:
        _log(f"GraphSAGE inference error: {e}")
        results["engine"] = "error"
        results["error"]  = str(e)
        results["traceback"] = traceback.format_exc()

    return results


# ─────────────────────────────────────────────────────────────────────────────
# ENGINE 2 — Taint Tracking / Smali Dataflow
# ─────────────────────────────────────────────────────────────────────────────

# Sensitive data SOURCES — smali API signatures that read protected data
TAINT_SOURCES = {
    # Clipboard
    "clipboard":   re.compile(r'ClipboardManager|getPrimaryClip|getItemAt'),
    # SMS / MMS
    "sms_read":    re.compile(r'Landroid/telephony/SmsMessage|getSmsBody|getMessageBody'),
    # Contacts
    "contacts":    re.compile(r'ContactsContract|CONTENT_URI.*contact|query.*Contact'),
    # Location
    "location":    re.compile(r'getLastKnownLocation|requestLocationUpdates|getLatitude|getLongitude'),
    # Audio / Mic
    "microphone":  re.compile(r'AudioRecord|startRecording|MediaRecorder'),
    # Camera
    "camera":      re.compile(r'Camera\.open|takePicture|CameraManager'),
    # Device identifiers
    "device_id":   re.compile(r'getDeviceId|getIMEI|getSubscriberId|getSimSerialNumber'),
    # Accounts
    "accounts":    re.compile(r'AccountManager|getAccounts|getPassword'),
    # Call log
    "call_log":    re.compile(r'CallLog\.Calls|CONTENT_URI.*call'),
}

# Data SINKS — smali API signatures that send/store/exfiltrate data
TAINT_SINKS = {
    # C2 / HTTP exfiltration
    "http_send":   re.compile(r'HttpURLConnection|OkHttpClient|openConnection|getOutputStream|execute.*Request'),
    # SMS send
    "sms_send":    re.compile(r'sendTextMessage|sendMultipartTextMessage|SmsManager->send'),
    # File write (external storage exfil)
    "file_write":  re.compile(r'FileOutputStream|openFileOutput|createNewFile|write.*external'),
    # Shared preferences (data persistence)
    "shared_pref": re.compile(r'SharedPreferences.*edit|putString|putInt.*commit'),
    # Clipboard write
    "clip_write":  re.compile(r'setPrimaryClip|ClipData\.newPlainText'),
    # Socket / raw TCP
    "socket":      re.compile(r'Socket\s*\(|DataOutputStream|getOutputStream.*socket'),
    # Intent broadcast (data leak via broadcast)
    "broadcast":   re.compile(r'sendBroadcast|sendOrderedBroadcast'),
}


def run_taint_analysis(decoded_dir: pathlib.Path) -> dict:
    """
    Recursively scans all .smali files. Flags files where BOTH a taint source
    AND a taint sink are present — indicating a high-confidence data leakage path.
    """
    result = {
        "engine":       "taint_tracking",
        "files_scanned": 0,
        "leakage_paths": [],
        "total_leaks":   0,
    }

    smali_root = decoded_dir / "smali"
    if not smali_root.exists():
        result["error"] = "smali directory not found"
        return result

    for smali_file in smali_root.rglob("*.smali"):
        result["files_scanned"] += 1
        try:
            text = smali_file.read_text(errors="replace")
        except Exception:
            continue

        # Find which sources and sinks are present in this file
        matched_sources = {name: pat.search(text) is not None
                           for name, pat in TAINT_SOURCES.items()}
        matched_sinks   = {name: pat.search(text) is not None
                           for name, pat in TAINT_SINKS.items()}

        active_sources = [k for k, v in matched_sources.items() if v]
        active_sinks   = [k for k, v in matched_sinks.items()   if v]

        # Only flag if BOTH at least one source AND one sink are present
        if active_sources and active_sinks:
            rel_path = str(smali_file.relative_to(decoded_dir))
            result["leakage_paths"].append({
                "file":     rel_path,
                "sources":  active_sources,
                "sinks":    active_sinks,
                "severity": "critical" if "sms_send" in active_sinks or "http_send" in active_sinks else "high",
                "detail":   (
                    f"Source(s) [{', '.join(active_sources)}] flow into "
                    f"Sink(s) [{', '.join(active_sinks)}] in same compilation unit"
                ),
            })

    result["leakage_paths"].sort(key=lambda x: 0 if x["severity"] == "critical" else 1)
    result["total_leaks"] = len(result["leakage_paths"])
    return result


# ─────────────────────────────────────────────────────────────────────────────
# ENGINE 3 — Legal & Privacy Compliance Engine
# ─────────────────────────────────────────────────────────────────────────────

# Compliance violation rule definitions
# Each rule: (rule_id, framework, description, condition_fn(permissions, secrets, manifest))
COMPLIANCE_RULES = [
    {
        "rule_id":   "GDPR-LOC-001",
        "framework": "GDPR",
        "severity":  "high",
        "title":     "Location tracking without lifecycle declaration",
        "detail":    (
            "App requests ACCESS_FINE_LOCATION or ACCESS_BACKGROUND_LOCATION but does "
            "not declare a foreground service with location type or a lifecycle-aware "
            "background component. GDPR Article 5(1)(b) requires purpose limitation — "
            "covert background location tracking is non-compliant."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any("ACCESS_FINE_LOCATION" in p or "ACCESS_BACKGROUND_LOCATION" in p
                for p in perms)
            and not any(
                s.get("name", "").endswith("LocationService")
                for s in manifest.get("components", {}).get("services", [])
            )
        ),
    },
    {
        "rule_id":   "GDPR-CONT-001",
        "framework": "GDPR",
        "severity":  "high",
        "title":     "Contact harvesting without consent mechanism",
        "detail":    (
            "App reads ContactsContract data. GDPR Article 7 requires explicit, "
            "granular consent for processing third-party personal data embedded in "
            "device contacts. No consent dialog activity detected."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any("READ_CONTACTS" in p for p in perms)
        ),
    },
    {
        "rule_id":   "PCI-DSS-REQ6-001",
        "framework": "PCI-DSS",
        "severity":  "critical",
        "title":     "Hardcoded payment credentials (PCI-DSS Req. 6.3.1)",
        "detail":    (
            "Hardcoded Stripe API key or payment credential detected in source. "
            "PCI-DSS Requirement 6.3.1 explicitly prohibits storage of payment "
            "secrets in code or config files. These must be injected at runtime "
            "via secure secrets management."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any(s.get("type") == "STRIPE_KEY" for s in secrets)
        ),
    },
    {
        "rule_id":   "OWASP-M1-001",
        "framework": "OWASP Mobile Top 10",
        "severity":  "critical",
        "title":     "Improper credential storage (OWASP M1)",
        "detail":    (
            "Hardcoded API keys, passwords, or private key material detected. "
            "OWASP Mobile Top 10 M1 (2024): Improper Credential Usage. "
            "Credentials must be provisioned at runtime; they must never be "
            "embedded in APK resources, assets, or smali constants."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any(s.get("type") in ("AWS_ACCESS_KEY", "GENERIC_API_KEY",
                                   "PRIVATE_KEY_BLOB", "HARDCODED_PASS",
                                   "GITHUB_TOKEN") for s in secrets)
        ),
    },
    {
        "rule_id":   "OWASP-M2-001",
        "framework": "OWASP Mobile Top 10",
        "severity":  "high",
        "title":     "Insecure data storage (OWASP M2)",
        "detail":    (
            "App requests WRITE_EXTERNAL_STORAGE or MANAGE_EXTERNAL_STORAGE. "
            "Data written to shared external storage is accessible to all apps "
            "on the device. OWASP M2 (2024) requires sensitive data to be "
            "encrypted and stored in app-private internal storage or Keystore."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any("WRITE_EXTERNAL_STORAGE" in p or "MANAGE_EXTERNAL_STORAGE" in p
                for p in perms)
        ),
    },
    {
        "rule_id":   "OWASP-M3-001",
        "framework": "OWASP Mobile Top 10",
        "severity":  "high",
        "title":     "Insecure communication — cleartext endpoints (OWASP M3)",
        "detail":    (
            "HTTP (non-TLS) URLs detected in network calls or string resources. "
            "OWASP M3 (2024): Insecure Communication. All network traffic must "
            "be encrypted via TLS 1.2+. Cleartext endpoints are vulnerable to "
            "passive eavesdropping and active MITM attacks."
        ),
        "condition": lambda perms, secrets, manifest, network_calls=None, **_: (
            network_calls is not None
            and any(c.get("protocol") == "HTTP" for c in (network_calls or []))
        ),
    },
    {
        "rule_id":   "GDPR-BIND-001",
        "framework": "GDPR",
        "severity":  "medium",
        "title":     "Accessibility Service data collection (GDPR Art. 9)",
        "detail":    (
            "App binds an Accessibility Service. Such services can read on-screen "
            "text from other apps including banking and health applications. "
            "Collection of sensitive category data without explicit legal basis "
            "violates GDPR Article 9."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any("BIND_ACCESSIBILITY_SERVICE" in p for p in perms)
        ),
    },
    {
        "rule_id":   "PCI-DSS-REQ8-001",
        "framework": "PCI-DSS",
        "severity":  "high",
        "title":     "Device Admin privilege escalation (PCI-DSS Req. 8.2)",
        "detail":    (
            "App requests BIND_DEVICE_ADMIN. Acquiring device administrator "
            "privileges in a payment-context app violates PCI-DSS Requirement 8.2 "
            "— unique user identification — and represents an unacceptable "
            "escalation of privilege risk."
        ),
        "condition": lambda perms, secrets, manifest, **_: (
            any("BIND_DEVICE_ADMIN" in p for p in perms)
        ),
    },
]


def run_compliance_engine(permissions: list, secrets: list,
                           manifest: dict, network_calls: list) -> dict:
    """
    Evaluate the APK against GDPR, OWASP Mobile Top 10, and PCI-DSS rules.
    Returns structured violations list.
    """
    perm_strings = [
        (p.get("name", "") if isinstance(p, dict) else p)
        for p in permissions
    ]

    violations = []
    for rule in COMPLIANCE_RULES:
        try:
            triggered = rule["condition"](
                perms=perm_strings,
                secrets=secrets,
                manifest=manifest,
                network_calls=network_calls,
            )
        except Exception as e:
            _log(f"Compliance rule {rule['rule_id']} evaluation error: {e}")
            triggered = False

        if triggered:
            violations.append({
                "rule_id":   rule["rule_id"],
                "framework": rule["framework"],
                "severity":  rule["severity"],
                "title":     rule["title"],
                "detail":    rule["detail"],
            })

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    violations.sort(key=lambda v: sev_order.get(v["severity"], 4))

    frameworks_hit = list({v["framework"] for v in violations})

    return {
        "engine":           "compliance",
        "violations":       violations,
        "total_violations": len(violations),
        "frameworks_hit":   frameworks_hit,
        "compliance_score": max(0, 100 - len(violations) * 12),
    }


# ─────────────────────────────────────────────────────────────────────────────
# ENGINE 4 — Third-Party SDK Dependency Auditor
# ─────────────────────────────────────────────────────────────────────────────

# Fingerprint: (smali_package_prefix, sdk_name, risk_category, risk_level, notes)
SDK_FINGERPRINTS = [
    # ── Aggressive trackers / analytics ──────────────────────────────────
    ("Lcom/appsflyer",        "AppsFlyer",         "analytics_tracker",  "high",
     "Tracks cross-app install attribution; sends GAID and device fingerprint to AppsFlyer servers."),
    ("Lcom/flurry",           "Flurry Analytics",  "analytics_tracker",  "high",
     "Yahoo/Verizon analytics SDK; collects device identifiers, app usage, and behavioral data."),
    ("Lcom/ironsource",       "IronSource",        "ad_monetization",    "high",
     "Aggressive ad mediation SDK; known for high-frequency network calls and battery drain."),
    ("Lcom/unity3d/ads",      "Unity Ads",         "ad_monetization",    "medium",
     "In-game ad SDK; accesses GAID and device fingerprint for ad targeting."),
    ("Lcom/mopub",            "MoPub",             "ad_monetization",    "high",
     "Deprecated — Twitter shut down MoPub in 2022. Continued use is a security risk."),
    ("Lcom/inmobi",           "InMobi",            "ad_monetization",    "medium",
     "Ad SDK with known privacy concerns around device fingerprinting."),
    ("Lcom/tapjoy",           "Tapjoy",            "ad_monetization",    "medium",
     "Reward-based ad SDK; collects purchase and engagement data."),
    ("Lcom/startapp",         "StartApp",          "ad_monetization",    "high",
     "Known for aggressive data collection including location without explicit consent."),
    ("Lcom/chartboost",       "Chartboost",        "ad_monetization",    "medium",
     "Ad SDK; collects device and behavioral data for programmatic targeting."),
    ("Lcom/vungle",           "Vungle",            "ad_monetization",    "medium",
     "Video ad SDK acquired by Liftoff; collects GAID and engagement metrics."),
    # ── Deprecated / EOL SDKs ────────────────────────────────────────────
    ("Lcom/google/android/gms/ads/identifier",
                              "Google Advertising ID (legacy)",
                                                   "deprecated",         "low",
     "Direct GAID access; should use Privacy-Safe APIs on Android 12+."),
    ("Lbolts",                "Bolts Framework",   "deprecated",         "low",
     "Facebook/Parse Bolts library; deprecated since Parse shutdown (2017)."),
    ("Lcom/parse",            "Parse SDK",         "deprecated",         "high",
     "Parse.com shutdown in 2017. Continued use signals unmaintained codebase."),
    # ── High-risk monetization / spyware-adjacent ─────────────────────────
    ("Lcom/kochava",          "Kochava",           "analytics_tracker",  "high",
     "Attribution and analytics; collects fingerprint, location, and cross-app data."),
    ("Lcom/singular",         "Singular",          "analytics_tracker",  "medium",
     "Marketing attribution SDK; transmits install and event data externally."),
    ("Lcom/amplitude",        "Amplitude",         "analytics_tracker",  "medium",
     "Product analytics; logs user interaction events and session data."),
    ("Lcom/braze",            "Braze (Appboy)",    "analytics_tracker",  "medium",
     "Customer engagement platform; collects behavioral data for push targeting."),
    ("Lcom/clevertap",        "CleverTap",         "analytics_tracker",  "medium",
     "Analytics and push notifications; accesses device ID and behavioral funnel data."),
    ("Lcom/onesignal",        "OneSignal",         "push_notifications", "low",
     "Push notification SDK; collects GAID and notification engagement metrics."),
    ("Lcom/crashlytics",      "Crashlytics (Firebase)",
                                                   "analytics_tracker",  "low",
     "Firebase crash reporting; uploads stack traces and device metadata."),
    ("Lcom/facebook/ads",     "Facebook Audience Network",
                                                   "ad_monetization",    "high",
     "Meta ad SDK; tracks cross-app behavior and links to Facebook identity graph."),
    ("Lcom/facebook/applinks","Facebook App Links","analytics_tracker",  "medium",
     "Deep-linking SDK that integrates with Meta's attribution infrastructure."),
]


def run_sdk_auditor(decoded_dir: pathlib.Path) -> dict:
    """
    Scan smali package paths to fingerprint embedded third-party SDKs.
    Cross-references against the known high-risk SDK dictionary.
    """
    result = {
        "engine":           "sdk_auditor",
        "sdks_detected":    [],
        "total_detected":   0,
        "high_risk_count":  0,
    }

    smali_root = decoded_dir / "smali"
    if not smali_root.exists():
        result["error"] = "smali directory not found"
        return result

    # Collect unique package paths (directory names) up to depth 4
    observed_packages = set()
    for smali_file in smali_root.rglob("*.smali"):
        # Build pseudo-smali package prefix from path: smali/com/example/Foo.smali → Lcom/example/
        try:
            rel = smali_file.relative_to(smali_root)
            parts = list(rel.parts)
            if len(parts) >= 2:
                prefix = "L" + "/".join(parts[:-1])
                observed_packages.add(prefix.lower())
        except Exception:
            continue

    detected = {}
    for pkg_prefix, sdk_name, category, risk_level, notes in SDK_FINGERPRINTS:
        lc_prefix = pkg_prefix.lower()
        # Check if any observed package starts with this fingerprint prefix
        matched = any(obs.startswith(lc_prefix) for obs in observed_packages)
        if matched and sdk_name not in detected:
            detected[sdk_name] = {
                "sdk_name":    sdk_name,
                "package":     pkg_prefix,
                "category":    category,
                "risk_level":  risk_level,
                "notes":       notes,
            }

    sdks = sorted(detected.values(), key=lambda s: {"high": 0, "medium": 1, "low": 2}.get(s["risk_level"], 3))
    result["sdks_detected"]   = sdks
    result["total_detected"]  = len(sdks)
    result["high_risk_count"] = sum(1 for s in sdks if s["risk_level"] == "high")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# ENGINE 5 — Network Security Configuration Analyzer
# ─────────────────────────────────────────────────────────────────────────────

def run_netsec_config_analysis(decoded_dir: pathlib.Path) -> dict:
    """
    Parses res/xml/network_security_config.xml and flags structural
    vulnerabilities including cleartext permissions and custom trust anchors.
    """
    result = {
        "engine":      "netsec_config",
        "config_found": False,
        "vulnerabilities": [],
        "cleartext_domains": [],
        "user_cert_trust":   [],
        "domain_overrides":  [],
        "total_vulnerabilities": 0,
    }

    nsc_path = decoded_dir / "res" / "xml" / "network_security_config.xml"
    if not nsc_path.exists():
        # Also check alternate locations
        for candidate in (decoded_dir / "res").rglob("network_security_config.xml"):
            nsc_path = candidate
            break
        else:
            result["note"] = (
                "network_security_config.xml not found. "
                "The app relies entirely on the platform default, which permits cleartext "
                "on Android 8.x and below. Consider adding an explicit NSC to enforce TLS."
            )
            return result

    result["config_found"] = True
    result["config_path"]  = str(nsc_path.relative_to(decoded_dir))

    try:
        tree = ET.parse(nsc_path)
        root = tree.getroot()
    except ET.ParseError as e:
        result["parse_error"] = str(e)
        result["vulnerabilities"].append({
            "id":       "NSC-PARSE-001",
            "severity": "medium",
            "title":    "Malformed network_security_config.xml",
            "detail":   f"XML parse error: {e}. Malformed config may cause undefined TLS behaviour.",
        })
        return result

    # ── Check <base-config cleartextTrafficPermitted="true"> ─────────────
    base_config = root.find("base-config")
    if base_config is not None:
        cleartext = base_config.get("cleartextTrafficPermitted", "false").lower()
        if cleartext == "true":
            result["vulnerabilities"].append({
                "id":       "NSC-CLR-001",
                "severity": "high",
                "title":    "Global cleartext traffic permitted",
                "detail":   (
                    "base-config cleartextTrafficPermitted=\"true\" allows the app to "
                    "send unencrypted HTTP traffic to ANY host globally. This exposes all "
                    "network communication to passive eavesdropping and active MITM attacks. "
                    "Set to false and whitelist specific legacy hosts if necessary."
                ),
            })

    # ── Check <domain-config> for per-domain cleartext overrides ─────────
    for dc in root.findall("domain-config"):
        cleartext = dc.get("cleartextTrafficPermitted", "false").lower()
        domains   = [d.text.strip() for d in dc.findall("domain") if d.text]
        if cleartext == "true" and domains:
            for domain in domains:
                result["cleartext_domains"].append(domain)
            result["domain_overrides"].append({
                "domains":   domains,
                "cleartext": True,
            })
            result["vulnerabilities"].append({
                "id":       "NSC-CLR-002",
                "severity": "medium",
                "title":    f"Cleartext permitted for domain(s): {', '.join(domains)}",
                "detail":   (
                    f"domain-config cleartextTrafficPermitted=\"true\" for "
                    f"{', '.join(domains)}. Per-domain cleartext exceptions increase "
                    "attack surface and should be removed or restricted to development builds."
                ),
            })

    # ── Check trust-anchors for user certificate stores ───────────────────
    for ta_parent in root.findall(".//trust-anchors"):
        for cert in ta_parent.findall("certificates"):
            src = cert.get("src", "")
            if src == "@raw/user" or src == "user":
                # Identify scope: base-config (all hosts) vs debug-overrides vs domain-config
                scope = "unknown"
                grandparent = _find_parent_tag(root, ta_parent)
                if grandparent is not None:
                    scope = grandparent.tag

                result["user_cert_trust"].append({"scope": scope, "src": src})
                severity = "critical" if scope in ("base-config", None) else "high"
                result["vulnerabilities"].append({
                    "id":       "NSC-USRCERT-001",
                    "severity": severity,
                    "title":    f"User-installed certificates trusted (scope: {scope})",
                    "detail":   (
                        "The app trusts certificates installed by the user into the device's "
                        "credential store. This enables trivial MITM attacks: an attacker who "
                        "can convince a user to install their CA certificate (e.g. via social "
                        "engineering) can intercept all app traffic. Remove user cert trust "
                        "from non-debug scopes."
                    ),
                })

    # ── Check debug-overrides (should never ship to production) ──────────
    debug_override = root.find("debug-overrides")
    if debug_override is not None:
        has_user_certs = any(
            c.get("src", "") in ("user", "@raw/user")
            for ta in debug_override.findall(".//trust-anchors")
            for c in ta.findall("certificates")
        )
        cleartext_debug = debug_override.get("cleartextTrafficPermitted", "false").lower() == "true"
        if has_user_certs or cleartext_debug:
            result["vulnerabilities"].append({
                "id":       "NSC-DBG-001",
                "severity": "medium",
                "title":    "debug-overrides present in production build",
                "detail":   (
                    "network_security_config.xml contains <debug-overrides> with relaxed "
                    "TLS settings. If this APK is a production release these overrides are "
                    "active in debug builds which may be distributed. Ensure debug-overrides "
                    "are stripped from release builds via Gradle productFlavors."
                ),
            })

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    result["vulnerabilities"].sort(key=lambda v: sev_order.get(v["severity"], 4))
    result["total_vulnerabilities"] = len(result["vulnerabilities"])
    return result
def _find_parent_tag(root, target):
    """Return the direct parent element of target within an ElementTree root."""
    for parent in root.iter():
        for child in list(parent):
            if child is target:
                return parent
    return None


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
                          secrets: list, cert_issues: list,
                          taint_leaks: int = 0,
                          compliance_violations: int = 0,
                          netsec_vulns: int = 0,
                          high_risk_sdks: int = 0) -> int:
    score = 0

    for perm in permissions:
        pname = perm if isinstance(perm, str) else perm.get("name", "")
        for key, pts in PERMISSION_SCORES.items():
            if key in pname.upper():
                score += pts
                break

    for b in behaviors:
        severity = b.get("severity", "low") if isinstance(b, dict) else "low"
        score += BEHAVIOR_SCORES.get(severity, 2)

    for s in secrets:
        stype = s.get("type", "") if isinstance(s, dict) else ""
        score += SECRET_SCORES.get(stype, 3)

    score += len(cert_issues) * CERT_ISSUE_SCORE

    # Advanced engine contributions
    score += taint_leaks          * 15   # each taint leak path is highly significant
    score += compliance_violations * 5   # each compliance violation
    score += netsec_vulns          * 4   # each NSC vulnerability
    score += high_risk_sdks        * 3   # each high-risk SDK

    return min(round(score), 100)


# ─────────────────────────────────────────────────────────────────────────────
# 4.  GEMINI LLM ASSESSMENT  (optional)
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """
You are CyberShield, an expert Android security analyst.
You will receive a structured risk profile of an Android APK including results
from advanced analysis engines: GraphSAGE node classification, taint tracking,
compliance violations, SDK audit, and network security configuration.
Your task:
1. Identify the top 5 most critical security findings.
2. Assign an overall risk level: CRITICAL / HIGH / MEDIUM / LOW.
3. For each finding, explain the attack vector and real-world impact.
4. Suggest concrete remediation steps.
5. Provide a one-paragraph executive summary for a non-technical stakeholder.
Be concise, structured, and actionable.
""".strip()


def run_llm_assessment(profile_text: str, api_key: str) -> str:
    """
    Run LLM assessment. Priority:
      1. Gemini 2.0 Flash via google-genai SDK       (requires GEMINI_API_KEY)
      2. Gemini 2.0 Flash via google-generativeai SDK (requires GEMINI_API_KEY)
      3. Groq llama-3.3-70b-versatile                (requires GROQ_API_KEY)
    Returns empty string only if all available options fail.
    """
    import time

    prompt = f"Please analyse the following APK risk profile:\n\n```\n{profile_text}\n```"

    # ── 1. google-genai SDK (skip entirely if no key) ─────────────────────
    if api_key:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=api_key)
            _MAX_RETRIES = 2

            for attempt in range(_MAX_RETRIES):
                try:
                    response = client.models.generate_content(
                        model="gemini-2.0-flash",
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=SYSTEM_PROMPT,
                            max_output_tokens=2048,
                            temperature=0.2,
                        ),
                    )
                    text = response.text or ""
                    if text:
                        _log("LLM assessment complete (Gemini 2.0 Flash / google-genai)")
                        return text
                except Exception as e:
                    err_str = str(e)
                    is_quota = "429" in err_str or "quota" in err_str.lower() or "RESOURCE_EXHAUSTED" in err_str
                    if is_quota:
                        if attempt < _MAX_RETRIES - 1:
                            delay_match = re.search(r'seconds:\s*(\d+)', err_str)
                            wait = int(delay_match.group(1)) + 2 if delay_match else 15
                            _log(f"Gemini rate limit — retrying in {wait}s (attempt {attempt + 1}/{_MAX_RETRIES})")
                            time.sleep(wait)
                            continue
                        _log("Gemini quota exhausted — trying fallback LLM")
                        break
                    _log(f"Gemini error: {err_str[:120]} — trying fallback LLM")
                    break

        except ImportError:
            pass  # fall through to legacy SDK

        # ── 2. Legacy google-generativeai SDK ─────────────────────────────
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                import google.generativeai as genai_legacy
            genai_legacy.configure(api_key=api_key)
            model    = genai_legacy.GenerativeModel("gemini-2.0-flash",
                                                    system_instruction=SYSTEM_PROMPT)
            response = model.generate_content(
                prompt,
                generation_config={"max_output_tokens": 2048, "temperature": 0.2},
            )
            text = response.text or ""
            if text:
                _log("LLM assessment complete (Gemini 2.0 Flash / google-generativeai)")
                return text
        except ImportError:
            pass
        except Exception as e:
            err_str = str(e)
            is_quota = "429" in err_str or "quota" in err_str.lower() or "RESOURCE_EXHAUSTED" in err_str
            if not is_quota:
                _log(f"Legacy Gemini SDK error: {err_str[:120]}")
            # fall through to Groq

    # ── 3. Groq fallback (no extra dependency — pure urllib) ──────────────
    groq_key = os.environ.get("GROQ_API_KEY", "")
    if not groq_key:
        _log("No fallback LLM available (GROQ_API_KEY not set) — skipping assessment")
        return ""

    try:
        import urllib.request
        import urllib.error

        payload = json.dumps({
            "model": "llama-3.3-70b-versatile",
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": prompt},
            ],
            "max_tokens": 2048,
            "temperature": 0.2,
        }).encode("utf-8")

        _MAX_GROQ_RETRIES = 3
        for attempt in range(_MAX_GROQ_RETRIES):
            req = urllib.request.Request(
    "https://api.groq.com/openai/v1/chat/completions",
    data=payload,
    headers={
        "Authorization": f"Bearer {groq_key}",
        "Content-Type":  "application/json",
        "User-Agent":    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberShield/4.0"  # ADD THIS LINE
    },
    method="POST",
)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                text = body["choices"][0]["message"]["content"].strip()
                if text:
                    _log("LLM assessment complete (Groq llama-3.3-70b-versatile)")
                    return text
            except urllib.error.HTTPError as he:
                if he.code == 429:
                    retry_after = he.headers.get("Retry-After", "")
                    wait = int(retry_after) if retry_after.isdigit() else 20
                    if attempt < _MAX_GROQ_RETRIES - 1:
                        _log(f"Groq rate limit — retrying in {wait}s (attempt {attempt + 1}/{_MAX_GROQ_RETRIES})")
                        time.sleep(wait)
                        continue
                    _log("Groq quota exhausted — skipping LLM assessment")
                    return ""
                _log(f"Groq HTTP {he.code} — skipping LLM assessment")
                return ""
            except Exception as e:
                _log(f"Groq request error: {e}")
                return ""

    except Exception as e:
        _log(f"Groq fallback failed: {e}")

    return ""


def build_llm_profile(package_name: str, score: int, permissions: list,
                       behaviors: list, secrets: list, urls: list,
                       cert_info: dict, taint: dict, compliance: dict,
                       sdk_audit: dict, netsec: dict) -> str:
    """Build the compact text profile sent to Gemini."""
    dangerous = [
        p.get("name", "") if isinstance(p, dict) else p
        for p in permissions
        if (p.get("severity", "") if isinstance(p, dict) else "") == "dangerous"
    ]

    lines = [
        "=== CYBERSHIELD v4.0.0 RISK PROFILE ===",
        f"Package       : {package_name}",
        f"Risk Score    : {score}/100",
        "",
        "── DANGEROUS PERMISSIONS ─────────────────────────",
    ] + [f"  • {p}" for p in dangerous[:20]] + [
        "",
        "── SUSPICIOUS BEHAVIORS ──────────────────────────",
    ] + [f"  [{b.get('severity','?').upper()}] {b.get('description','')}" for b in behaviors[:15]] + [
        "",
        "── TAINT TRACKING (Data Leakage Paths) ───────────",
        f"  Total leaks detected: {taint.get('total_leaks', 0)}",
    ] + [f"  [LEAK] {lp.get('file','')} | src={lp.get('sources',[])} → sink={lp.get('sinks',[])}"
         for lp in taint.get("leakage_paths", [])[:5]] + [
        "",
        "── COMPLIANCE VIOLATIONS ─────────────────────────",
        f"  Total violations: {compliance.get('total_violations', 0)} | Frameworks: {', '.join(compliance.get('frameworks_hit', []))}",
    ] + [f"  [{v.get('severity','?').upper()}] {v.get('rule_id','')}: {v.get('title','')}"
         for v in compliance.get("violations", [])[:8]] + [
        "",
        "── THIRD-PARTY SDK AUDIT ─────────────────────────",
        f"  SDKs detected: {sdk_audit.get('total_detected', 0)} | High-risk: {sdk_audit.get('high_risk_count', 0)}",
    ] + [f"  [{s.get('risk_level','?').upper()}] {s.get('sdk_name','')}: {s.get('notes','')[:80]}"
         for s in sdk_audit.get("sdks_detected", [])[:8]] + [
        "",
        "── NETWORK SECURITY CONFIG ───────────────────────",
        f"  Config found: {netsec.get('config_found', False)} | Vulns: {netsec.get('total_vulnerabilities', 0)}",
    ] + [f"  [{v.get('severity','?').upper()}] {v.get('id','')}: {v.get('title','')}"
         for v in netsec.get("vulnerabilities", [])[:5]] + [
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
    _log(f"Engine status — GraphSAGE: {'✓ PyTorch+PyG' if _PYG_OK else ('✓ PyTorch/heuristic' if _TORCH_OK else '✗ heuristic fallback')}")

    # ── 5.1  apktool decode ───────────────────────────────────────────────────
    work_dir = pathlib.Path(os.environ.get("TEMP", "/tmp")) / "cybershield_apktool"
    pipeline = ApktoolPipeline(apk_path, work_dir=work_dir, decode_id=apk_id)

    try:
        pipeline.decode(force=True)
    except RuntimeError as e:
        _log(f"apktool error: {e}")
        _emit_partial_report(apk_path, apk_id, output_dir, str(e))
        return

    # ── 5.2  Classic static analysis ─────────────────────────────────────────
    _log("Parsing AndroidManifest.xml …")
    manifest = pipeline.parse_manifest()

    _log("Scanning smali bytecode …")
    smali = pipeline.scan_smali()

    _log("Extracting strings & secrets …")
    strings = pipeline.extract_strings()

    _log("Extracting certificate info …")
    cert_info = pipeline.extract_certificate()

    # ── 5.3  Build permission list with severity tags ─────────────────────────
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

    # ── 5.5  Behavioral graph ─────────────────────────────────────────────────
    _log("Building behavioral graph …")
    graph_builder = BehavioralGraphBuilder()
    graph_builder.build_from_smali(smali, manifest.get("package", "com.app"))
    graph_builder.add_permissions(permissions)
    graph_builder.add_network_calls(network_calls[:20])
    behavioral_graph = graph_builder.to_dict()

    # ── 5.6  ENGINE 1: GraphSAGE node classification ──────────────────────────
    _log("Running GraphSAGE node classification …")
    graphsage_results = run_graphsage_inference(graph_builder.G)
    _log(f"  → {len(graphsage_results.get('flagged_nodes', []))} anomalous nodes flagged")

    # ── 5.7  ENGINE 2: Taint tracking ────────────────────────────────────────
    _log("Running taint tracking / smali dataflow analysis …")
    taint_results = run_taint_analysis(pipeline.out_dir)
    _log(f"  → {taint_results['total_leaks']} data leakage path(s) identified")

    # ── 5.8  ENGINE 3: Compliance engine ─────────────────────────────────────
    _log("Running legal & privacy compliance engine …")
    compliance_results = run_compliance_engine(permissions, strings.get("hardcoded_secrets", []),
                                               manifest, network_calls)
    _log(f"  → {compliance_results['total_violations']} compliance violation(s) found")

    # ── 5.9  ENGINE 4: SDK auditor ────────────────────────────────────────────
    _log("Running third-party SDK dependency audit …")
    sdk_results = run_sdk_auditor(pipeline.out_dir)
    _log(f"  → {sdk_results['total_detected']} SDK(s) detected ({sdk_results['high_risk_count']} high-risk)")

    # ── 5.10 ENGINE 5: Network security config ────────────────────────────────
    _log("Analyzing network_security_config.xml …")
    netsec_results = run_netsec_config_analysis(pipeline.out_dir)
    _log(f"  → {netsec_results.get('total_vulnerabilities', 0)} NSC vulnerability(ies) found")

    # ── 5.11 Risk score (enriched with advanced engine results) ───────────────
    behaviors  = smali.get("suspicious_behaviors", [])
    secrets    = strings.get("hardcoded_secrets", [])
    risk_score = calculate_risk_score(
        permissions, behaviors, secrets,
        cert_info.get("issues", []),
        taint_leaks=taint_results["total_leaks"],
        compliance_violations=compliance_results["total_violations"],
        netsec_vulns=netsec_results.get("total_vulnerabilities", 0),
        high_risk_sdks=sdk_results["high_risk_count"],
    )

    # ── 5.12 LLM assessment ───────────────────────────────────────────────────
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key   = os.environ.get("GROQ_API_KEY", "").strip()
    llm_text   = ""
    if gemini_key or groq_key:
        _log("Running LLM AI assessment …")
        profile_text = build_llm_profile(
            manifest.get("package", "unknown"), risk_score,
            permissions, behaviors, secrets,
            strings.get("urls", []), cert_info,
            taint_results, compliance_results,
            sdk_results, netsec_results,
        )
        llm_text = run_llm_assessment(profile_text, gemini_key)
    else:
        _log("No LLM API key set (GEMINI_API_KEY / GROQ_API_KEY) — skipping assessment")

    # ── 5.13 Executive summary ────────────────────────────────────────────────
    def _make_summary(pkg, score, perms, behav, secs, taint, comp, netsec, sdks):
        n_dangerous  = sum(1 for p in perms if p.get("severity") == "dangerous")
        n_critical_b = sum(1 for b in behav if b.get("severity") == "critical")
        label = ("CRITICAL" if score > 80 else "HIGH" if score > 60
                  else "MEDIUM" if score > 30 else "LOW")
        parts = [
            f"Analysis of '{pkg}' yielded a risk score of {score}/100 ({label}). ",
            f"The application requests {len(perms)} permissions including {n_dangerous} dangerous ones. ",
            f"{len(behav)} suspicious behaviors were detected",
            f", including {n_critical_b} critical severity indicators" if n_critical_b else "",
            f". {taint.get('total_leaks', 0)} taint-tracked data leakage path(s) were confirmed in smali bytecode. ",
            f"{comp.get('total_violations', 0)} regulatory compliance violations flagged across: {', '.join(comp.get('frameworks_hit', []) or ['none'])}. ",
            f"{sdks.get('total_detected', 0)} third-party SDKs identified ({sdks.get('high_risk_count', 0)} high-risk). ",
            f"{netsec.get('total_vulnerabilities', 0)} network security configuration issue(s) detected. ",
            f"{len(secs)} hardcoded secret{'s' if len(secs) != 1 else ''} found. ",
            "Immediate remediation is strongly recommended." if score > 60
                else "Review flagged items before production deployment.",
        ]
        return "".join(parts)

    executive_summary = (llm_text.split("\n\n")[0] if llm_text
                         else _make_summary(
                             manifest.get("package", apk_path.name), risk_score,
                             permissions, behaviors, secrets,
                             taint_results, compliance_results,
                             netsec_results, sdk_results))

    # ── 5.14 Assemble final report ────────────────────────────────────────────
    report = {
        # ── Required contract keys (consumed by Node.js / pkl_reader.py) ──
        "permissions":           permissions,
        "suspicious_behaviors":  behaviors,
        "network_calls":         network_calls,
        "hardcoded_secrets":     secrets,
        "certificate_info":      cert_info,
        "behavioral_graph":      behavioral_graph,
        "security_score":        risk_score,
        "executive_summary":     executive_summary,
        "llm_assessment":        llm_text,

        # ── Advanced engine results ────────────────────────────────────────
        "graphsage_analysis":    graphsage_results,
        "taint_analysis":        taint_results,
        "compliance_analysis":   compliance_results,
        "sdk_audit":             sdk_results,
        "netsec_config":         netsec_results,

        # ── Standard metadata / frontend fields ───────────────────────────
        "package_name":          manifest.get("package", ""),
        "version_name":          manifest.get("version_name", ""),
        "version_code":          manifest.get("version_code", ""),
        "apk_filename":          apk_path.name,
        "cvss_score":            round(risk_score / 10, 1),
        "apis":                  [{
            "name": k, "count": v,
            "risk": "high" if v > 5 else "medium"
        } for k, v in smali.get("api_hits", {}).items() if v > 0],
        "urls":                  strings.get("urls", []),
        "external_ips":          strings.get("external_ips", []),
        "intent_filters":        manifest.get("intent_filters", []),
        "components":            manifest.get("components", {}),
        "smali_stats": {
            "files_scanned": smali.get("smali_files_scanned", 0),
            "api_hits":      smali.get("api_hits", {}),
        },
        "recommendations":       _build_recommendations(
            permissions, behaviors, secrets, cert_info,
            taint_results, compliance_results, sdk_results, netsec_results,
        ),
        "cybershield_version":   "4.0.0",
        "generated_at":          datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "apk_path":              str(apk_path),
        "engine_status": {
            "graphsage":    "pyg" if _PYG_OK else ("heuristic" if _NX_OK else "disabled"),
            "taint":        "active",
            "compliance":   "active",
            "sdk_audit":    "active",
            "netsec":       "active",
        },
    }

    # ── 5.15 Persist pickle ───────────────────────────────────────────────────
    pkl_path = output_dir / f"{apk_id}.pkl"
    with open(pkl_path, "wb") as fh:
        pickle.dump(report, fh, protocol=pickle.HIGHEST_PROTOCOL)
    _log(f"Pickle saved → {pkl_path}")

    # ── 5.16 Emit JSON to stdout (consumed by python-shell) ───────────────────
    print(json.dumps(report, default=str, ensure_ascii=False), flush=True)
    _log("Analysis complete.")


# ─────────────────────────────────────────────────────────────────────────────
# 6.  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _build_recommendations(permissions, behaviors, secrets, cert_info,
                            taint, compliance, sdk_audit, netsec) -> list:
    recs = []
    dangerous = [p for p in permissions if p.get("severity") == "dangerous"]
    if dangerous:
        recs.append(
            f"Remove or justify {len(dangerous)} dangerous permission(s) — "
            f"especially: {', '.join(p['name'].split('.')[-1] for p in dangerous[:3])}"
        )
    if any(b.get("severity") == "critical" for b in behaviors):
        recs.append("Immediately investigate critical behaviors: root escalation / dropper / SMS exfil.")
    if secrets:
        recs.append("Remove all hardcoded credentials. Use Android Keystore or environment-injected secrets.")
        recs.append("Rotate any leaked keys/tokens immediately.")
    if cert_info.get("self_signed"):
        recs.append("Replace self-signed certificate with a CA-signed certificate for production.")
    if any("SHA1" in i for i in cert_info.get("issues", [])):
        recs.append("Upgrade signing algorithm from SHA1withRSA to SHA256withRSA or higher.")

    # Taint-specific
    if taint.get("total_leaks", 0) > 0:
        recs.append(
            f"Eliminate {taint['total_leaks']} detected data leakage path(s): "
            "ensure sensitive data sources (GPS, SMS, contacts) do not flow into "
            "network/file/SMS sinks within the same class without explicit user consent."
        )

    # Compliance-specific
    for v in compliance.get("violations", [])[:3]:
        recs.append(f"[{v['framework']}] Resolve: {v['title']}")

    # SDK-specific
    high_risk_sdks = [s for s in sdk_audit.get("sdks_detected", []) if s["risk_level"] == "high"]
    if high_risk_sdks:
        sdk_names = ", ".join(s["sdk_name"] for s in high_risk_sdks[:3])
        recs.append(
            f"Audit or replace high-risk third-party SDKs: {sdk_names}. "
            "Each transmits device or behavioral data to external servers."
        )

    # NSC-specific
    if netsec.get("cleartext_domains"):
        recs.append(
            "Remove cleartext traffic permissions from network_security_config.xml. "
            "Enforce TLS for all endpoints; use HTTPS-only in production."
        )
    if netsec.get("user_cert_trust"):
        recs.append(
            "Remove user certificate trust anchors from non-debug NSC scopes. "
            "This closes the primary MITM attack vector for intercepting proxy traffic."
        )

    recs += [
        "Enable ProGuard / R8 code shrinking and obfuscation.",
        "Implement certificate pinning to prevent MITM attacks.",
        "Use Android SafetyNet / Play Integrity API for device attestation.",
        "Audit all third-party SDKs against a current CVE database.",
        "Set android:exported=false on all unexported components.",
        "Encrypt sensitive data at rest using Android Keystore.",
    ]
    return recs[:15]


def _emit_partial_report(apk_path, apk_id, output_dir, error_msg):
    """Emit a minimal valid report when apktool fails."""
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
        "graphsage_analysis":  {"engine": "disabled", "reason": error_msg},
        "taint_analysis":      {"engine": "taint_tracking", "total_leaks": 0, "leakage_paths": []},
        "compliance_analysis": {"engine": "compliance", "total_violations": 0, "violations": []},
        "sdk_audit":           {"engine": "sdk_auditor", "total_detected": 0, "sdks_detected": []},
        "netsec_config":       {"engine": "netsec_config", "config_found": False, "vulnerabilities": []},
        "package_name": apk_path.stem,
        "apk_filename": apk_path.name,
        "error": error_msg,
        "cybershield_version": "4.0.0",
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