#!/usr/bin/env python3
"""
pkl_reader.py — Deserializes a cybershield_report.pkl file and outputs JSON to stdout.
Called by the Node.js backend via python-shell.

Usage: python3 pkl_reader.py <path_to_pkl>
"""

import sys
import json
import pickle
import os
import traceback

# FIX #6: Maximum .pkl size we are willing to deserialize (50 MB).
# A legitimate CyberShield report is tiny (< 1 MB even with large graphs).
# An oversized file almost certainly indicates corruption or a crafted payload.
_MAX_PKL_BYTES = 50 * 1024 * 1024   # 50 MB


def safe_serialize(obj, depth=0):
    """Recursively convert an object to JSON-serializable form."""
    if depth > 10:
        return str(obj)
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, bytes):
        try:
            return obj.decode('utf-8')
        except Exception:
            return obj.hex()
    if isinstance(obj, dict):
        return {str(k): safe_serialize(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [safe_serialize(item, depth + 1) for item in obj]
    # NetworkX Graph
    try:
        import networkx as nx
        if isinstance(obj, (nx.Graph, nx.DiGraph)):
            return {
                'nodes': list(obj.nodes(data=True)),
                'edges': [{'source': u, 'target': v, **d} for u, v, d in obj.edges(data=True)],
                'type': type(obj).__name__,
            }
    except ImportError:
        pass
    # Generic object — try __dict__
    if hasattr(obj, '__dict__'):
        return safe_serialize(vars(obj), depth + 1)
    return str(obj)


# FIX #5: normalize_report() previously tried to paper over missing fields by
# mapping old/alternative key names to the canonical contract keys.  hack.py
# v3.0.1 already writes every canonical key directly, so blind aliasing adds
# confusion without benefit.
#
# The function is kept but now only fills in *missing* keys with safe empty
# defaults — it never overwrites a key that is already present, and it no
# longer tries to guess alternative field names from older versions.
# If you ever need to read pkl files produced by an older hack.py, add an
# explicit version-gated branch here rather than blindly aliasing.
def normalize_report(raw: dict) -> dict:
    """
    Ensure all contract keys expected by the Node.js frontend are present.
    Keys already in the report are left untouched.
    Only fills genuine gaps with safe empty defaults so the frontend never
    receives a KeyError.
    """
    if not isinstance(raw, dict):
        # Should never happen after safe_serialize, but guard defensively.
        return {
            "permissions": [], "suspicious_behaviors": [],
            "network_calls": [], "hardcoded_secrets": [],
            "certificate_info": {}, "behavioral_graph": {"nodes": [], "edges": []},
            "security_score": 0, "executive_summary": "",
            "llm_assessment": "", "error": "pkl contained non-dict root object",
        }

    DEFAULTS = {
        "permissions":        [],
        "suspicious_behaviors": [],
        "network_calls":      [],
        "hardcoded_secrets":  [],
        "certificate_info":   {},
        "behavioral_graph":   {"nodes": [], "edges": []},
        "security_score":     None,
        "executive_summary":  "",
        "llm_assessment":     "",
    }

    # setdefault fills only truly absent keys — present values are preserved.
    for key, default in DEFAULTS.items():
        raw.setdefault(key, default)

    return raw


def main():
    if len(sys.argv) < 2:
        print(json.dumps({'error': 'Usage: pkl_reader.py <path_to_pkl>'}))
        sys.exit(1)

    pkl_path = sys.argv[1]

    if not os.path.exists(pkl_path):
        print(json.dumps({'error': f'File not found: {pkl_path}'}))
        sys.exit(1)

    # FIX #6: Reject oversized files before deserializing to avoid OOM /
    # infinite-loop attacks from a crafted pickle.
    file_size = os.path.getsize(pkl_path)
    if file_size > _MAX_PKL_BYTES:
        print(json.dumps({
            'error': f'pkl file too large ({file_size} bytes > {_MAX_PKL_BYTES} limit). '
                     f'Possible corruption or crafted payload.',
            'pkl_path': pkl_path,
        }))
        sys.exit(1)

    try:
        with open(pkl_path, 'rb') as f:
            raw = pickle.load(f)

        serialized = safe_serialize(raw)
        normalized = normalize_report(serialized)
        print(json.dumps(normalized, default=str, ensure_ascii=False))

    except Exception as e:
        error_info = {
            'error': str(e),
            'traceback': traceback.format_exc(),
            'pkl_path': pkl_path,
        }
        print(json.dumps(error_info))
        sys.exit(1)


if __name__ == '__main__':
    main()