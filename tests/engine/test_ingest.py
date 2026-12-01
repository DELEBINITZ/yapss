import glob

import yaml

from engine.ingest import convert_tree
from engine.template import parse_template

SUPPORTED = """
id: supported-one
info: {name: ok, severity: info, tags: [exposure]}
http:
  - method: GET
    path: ["{{BaseURL}}/x"]
    matchers:
      - {type: status, status: [200]}
"""

UNSUPPORTED = """
id: binary-one
info: {name: no, severity: info, tags: [cve]}
http:
  - method: GET
    path: ["{{BaseURL}}/y"]
    matchers:
      - {type: binary, binary: ["ffd8ffe0"]}
"""


def test_convert_tree_counts_and_writes(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.yaml").write_text(SUPPORTED)
    (src / "b.yaml").write_text(UNSUPPORTED)
    out = tmp_path / "out"

    converted, skipped, total = convert_tree(str(src), str(out))
    assert (converted, skipped, total) == (1, 1, 2)

    files = glob.glob(str(out / "*.yaml"))
    assert len(files) == 1
    with open(files[0]) as handle:
        parse_template(yaml.safe_load(handle))  # the written template is engine-valid
