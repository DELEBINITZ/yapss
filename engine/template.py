"""Template loading, validation, and gating.

Safety: templates may only use the HTTP request protocol. ``code``,
``javascript``, and ``network`` protocols are rejected outright — a
multi-tenant scanner must not execute arbitrary code/script content.
"""
import logging
import os

import yaml

logger = logging.getLogger(__name__)

_FORBIDDEN = ("code", "javascript", "network")
# libyaml C loader is ~10x faster — matters when a vendored corpus is thousands
# of files loaded per scan.
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_CACHE = {}  # directory -> List[Template]


class TemplateError(Exception):
    pass


class Template(object):
    def __init__(self, id, info, fingerprint, ports, requests):
        self.id = id
        self.info = info or {}
        self.fingerprint = fingerprint or {}
        self.ports = ports or []
        self.requests = requests or []

    @property
    def tags(self):
        return self.info.get("tags") or []

    @property
    def cve(self):
        return self.info.get("cve")

    @property
    def severity(self):
        return self.info.get("severity", "info")


def parse_template(doc, source=None):
    """Validate a loaded YAML doc into a ``Template`` or raise ``TemplateError``."""
    if not isinstance(doc, dict):
        raise TemplateError("template is not a mapping: %s" % source)
    if not doc.get("id"):
        raise TemplateError("template missing id: %s" % source)
    if "info" not in doc:
        raise TemplateError("template %s missing info" % doc.get("id"))
    for key in _FORBIDDEN:
        if key in doc:
            raise TemplateError("forbidden protocol %r in template %s" % (key, doc.get("id")))
    requests = doc.get("requests")
    if requests is None:
        requests = doc.get("http") or []
    return Template(doc["id"], doc.get("info"), doc.get("fingerprint"), doc.get("ports"), requests)


def load_templates(directory, use_cache=True):
    """Load all valid templates under ``directory``; skip (log) invalid ones.

    Results are cached per directory (templates are static during a worker's
    life); pass ``use_cache=False`` to force a fresh read.
    """
    if use_cache and directory in _CACHE:
        return _CACHE[directory]
    out = []
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if not (name.endswith(".yaml") or name.endswith(".yml")):
                continue
            path = os.path.join(root, name)
            try:
                with open(path) as handle:
                    doc = yaml.load(handle, Loader=_LOADER)
                out.append(parse_template(doc, path))
            except TemplateError as exc:
                logger.warning("skipping invalid template %s: %s", path, exc)
            except Exception as exc:  # malformed YAML etc.
                logger.warning("failed to load template %s: %s", path, exc)
    if use_cache:
        _CACHE[directory] = out
    return out


def clear_cache():
    _CACHE.clear()


def applicable(template, ports, technologies):
    """Port gate AND fingerprint gate; an empty gate always applies."""
    if template.ports and not any(p in template.ports for p in ports):
        return False
    required = template.fingerprint.get("technologies") if template.fingerprint else None
    if required and not any(t in (technologies or []) for t in required):
        return False
    return True
