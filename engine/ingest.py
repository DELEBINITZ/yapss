"""Bulk ingest of nuclei-style templates into the engine's schema.

``convert_tree`` walks a source directory of nuclei templates, converts the
safe/supported ones (see ``engine.convert``), and writes them to an output
directory as engine templates. Returns ``(converted, skipped, total)`` so the
sync tool can report exactly how many were dropped (no silent cap).
"""
import json
import os
import re

import yaml

from engine.convert import convert_nuclei

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load_fingerprint_keys(path):
    try:
        with open(path) as handle:
            return set(json.load(handle).keys())
    except (IOError, ValueError):
        return set()


def _safe_name(template_id):
    return _SAFE.sub("-", str(template_id))[:200]


def convert_tree(src_dir, out_dir, fingerprint_keys=None):
    converted = skipped = total = 0
    for root, _dirs, files in os.walk(src_dir):
        for name in files:
            if not (name.endswith(".yaml") or name.endswith(".yml")):
                continue
            total += 1
            path = os.path.join(root, name)
            try:
                with open(path) as handle:
                    doc = yaml.load(handle, Loader=_LOADER)
            except Exception:
                skipped += 1
                continue
            out = convert_nuclei(doc, fingerprint_keys)
            if out is None:
                skipped += 1
                continue
            os.makedirs(out_dir, exist_ok=True)
            dest = os.path.join(out_dir, _safe_name(out["id"]) + ".yaml")
            with open(dest, "w") as handle:
                yaml.safe_dump(out, handle, sort_keys=False, default_flow_style=False, width=120)
            converted += 1
    return converted, skipped, total
