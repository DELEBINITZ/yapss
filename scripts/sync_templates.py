#!/usr/bin/env python3
"""Sync-at-build: fetch the nuclei-templates corpus and convert the safe,
supported HTTP detection templates into the yapss engine's schema.

Third-party templates are NOT committed to this repo (they carry their own
license). This tool pulls them on demand into a git-ignored directory
(default ``engine/vendor_templates/``) so coverage becomes a data subscription.

Usage:
  python3 scripts/sync_templates.py            # clone upstream + convert
  python3 scripts/sync_templates.py --src DIR  # convert an existing checkout

The clone is treated as untrusted data: templates are read with yaml.safe_load
only; nothing from the cloned tree is executed or imported.
"""
import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.ingest import convert_tree, load_fingerprint_keys  # noqa: E402

REPO = "https://github.com/projectdiscovery/nuclei-templates"
DEFAULT_OUT = os.path.join(ROOT, "engine", "vendor_templates")
FP = os.path.join(ROOT, "data", "fingerprints.json")


def fetch_repo(dest):
    subprocess.check_call(["git", "clone", "--depth", "1", REPO, dest])


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", help="existing nuclei-templates checkout (skips clone)")
    parser.add_argument("--out", default=DEFAULT_OUT, help="output dir for converted templates")
    parser.add_argument("--subdir", default="http", help="subdir of the corpus to ingest")
    args = parser.parse_args(argv[1:])

    keys = load_fingerprint_keys(FP)

    tmp = None
    try:
        if args.src:
            src_root = args.src
        else:
            tmp = tempfile.mkdtemp(prefix="nuclei-src-")
            print("cloning %s (depth 1) ..." % REPO)
            fetch_repo(tmp)
            src_root = tmp
        src = os.path.join(src_root, args.subdir)
        if not os.path.isdir(src):
            src = src_root
        print("converting from %s -> %s" % (src, args.out))
        converted, skipped, total = convert_tree(src, args.out, keys)
        print("converted %d, skipped %d (of %d templates)" % (converted, skipped, total))
    finally:
        if tmp and os.path.isdir(tmp):
            subprocess.call(["rm", "-rf", tmp])


if __name__ == "__main__":
    main(sys.argv)
