import os

from engine.template import clear_cache, load_templates

TMPL = "id: c1\ninfo: {name: c1, severity: info, tags: [exposure]}\nrequests: []\n"


def test_load_cache_avoids_reparse(tmp_path):
    clear_cache()
    d = tmp_path / "t"
    d.mkdir()
    f = d / "a.yaml"
    f.write_text(TMPL)
    first = load_templates(str(d))
    assert len(first) == 1
    # remove the file; a cached load still returns the parsed template
    os.remove(str(f))
    second = load_templates(str(d))
    assert len(second) == 1 and second[0].id == "c1"
    # explicit no-cache reload reflects the now-empty dir
    assert load_templates(str(d), use_cache=False) == []


def test_clear_cache(tmp_path):
    clear_cache()
    d = tmp_path / "t"
    d.mkdir()
    (d / "a.yaml").write_text(TMPL)
    load_templates(str(d))
    clear_cache()
    (d / "a.yaml").unlink()
    assert load_templates(str(d)) == []  # cache cleared -> re-reads empty dir
