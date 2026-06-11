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
        if isinstance(obj, nx.Graph) or isinstance(obj, nx.DiGraph):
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


def normalize_report(raw):
    """
    Normalize various possible field names from hack.py output into a consistent structure.
    This handles differences between versions of hack.py.
    """
    if not isinstance(raw, dict):
        raw = safe_serialize(raw)

    # Ensure common field names
    normalized = dict(raw)

    # Normalize permissions
    if 'permissions' not in normalized:
        normalized['permissions'] = normalized.get('permission_list', normalized.get('perms', []))

    # Normalize behaviors
    if 'suspicious_behaviors' not in normalized:
        normalized['suspicious_behaviors'] = normalized.get('behaviors', normalized.get('suspicious', []))

    # Normalize secrets
    if 'hardcoded_secrets' not in normalized:
        normalized['hardcoded_secrets'] = normalized.get('secrets', normalized.get('hardcoded', []))

    # Normalize certificate
    if 'certificate_info' not in normalized:
        normalized['certificate_info'] = normalized.get('certificate', normalized.get('cert_info', {}))

    # Normalize scores
    if 'security_score' not in normalized:
        normalized['security_score'] = normalized.get('risk_score', normalized.get('score', None))

    # Normalize LLM assessment
    if 'llm_assessment' not in normalized:
        normalized['llm_assessment'] = (
            normalized.get('ai_assessment') or
            normalized.get('gemini_response') or
            normalized.get('threat_assessment') or
            normalized.get('report_text') or
            ''
        )

    # Normalize executive summary
    if 'executive_summary' not in normalized:
        normalized['executive_summary'] = normalized.get('summary', normalized.get('exec_summary', ''))

    # Extract network calls from behavioral graph if needed
    if 'network_calls' not in normalized:
        normalized['network_calls'] = normalized.get('networkCalls', normalized.get('network', []))

    # Normalize behavioral graph
    if 'behavioral_graph' not in normalized:
        graph_data = normalized.get('graph', normalized.get('behavior_graph', None))
        if graph_data:
            normalized['behavioral_graph'] = graph_data
        else:
            normalized['behavioral_graph'] = {'nodes': [], 'edges': []}

    return normalized


def main():
    if len(sys.argv) < 2:
        print(json.dumps({'error': 'Usage: pkl_reader.py <path_to_pkl>'}))
        sys.exit(1)

    pkl_path = sys.argv[1]

    if not os.path.exists(pkl_path):
        print(json.dumps({'error': f'File not found: {pkl_path}'}))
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