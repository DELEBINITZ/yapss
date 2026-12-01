"""yapss entry point + local CLI harness.

``main((asset, asset_type, ports), scan_id=..., config_path=...)`` reads the
config, builds the scanner, and returns the structured ``run_scan`` result
({findings, degraded, skipped, technologies}). Also runnable directly:

    python3 main.py <asset> <asset_type> <port,port,...>
"""
import json
import sys

import yaml

from yapss import YAPSS


def read_config(conf_path):
    with open(conf_path) as handle:
        return yaml.safe_load(handle)


def main(user_input, scan_id="local", config_path="config.yaml", config=None):
    if config is None:
        config = read_config(config_path)
    scanner = YAPSS(config)
    asset, asset_type, ports = user_input
    return scanner.run_scan(asset, asset_type, ports, scan_id=scan_id)


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) < 3:
        print("usage: python3 main.py <asset> <asset_type> <port,port,...>")
        sys.exit(2)
    asset = args[0]
    asset_type = args[1]
    ports = [int(p) for p in args[2].split(",") if p.strip()]
    result = main((asset, asset_type, ports))
    print(json.dumps(result, indent=2, default=str))
