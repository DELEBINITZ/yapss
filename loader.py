"""Plugin discovery, loading, and crash-isolated execution.

Two hardening changes over the original:
  - ``Plugin.run`` ALWAYS puts exactly one item on the result queue — the
    plugin's result, or ``{name: {"error": ...}}`` if it raised. A crashing
    plugin never silently vanishes from the scan.
  - The loader records every skipped plugin (bad/missing config, import error)
    in ``.skipped`` so the task can report partial coverage.
Plugin ``config.yaml`` may carry an optional ``technologies:`` list for
fingerprint-gated dispatch.
"""
import importlib.util
import logging
import os
import traceback
from types import ModuleType
from typing import List

import yaml

logger = logging.getLogger(__name__)


class Plugin(object):
    def __init__(self, name, config, plugin):
        # type: (str, dict, ModuleType) -> None
        self.name = name
        self.config = config
        self._plugin = plugin

    def run(self, asset, open_ports, result_queue, runtime_config=None):
        """Run the plugin, putting exactly one result (or error) on the queue.

        The plugin is called with a merged config: the runtime sections it needs
        (``http`` proxy/timeouts, ``interactsh``, ``_scan_id``) plus this plugin's
        own static fields. Without this merge a plugin would build a direct
        (unproxied) session and cache under a bogus scan id — the exact silent
        failure this project exists to remove.
        """
        try:
            eligible_ports = [p for p in open_ports if p in self.config.get("ports", [])]
            call_config = dict(runtime_config or {})
            call_config.update(self.config)  # plugin fields are disjoint from runtime sections
            result = self._plugin.run(asset, eligible_ports, call_config)
            result_queue.put({self.name: result})
        except Exception as exc:  # isolation: a crash becomes a recorded result
            logger.error("plugin %s crashed: %s", self.name, exc)
            result_queue.put({self.name: {
                "error": repr(exc),
                "traceback": traceback.format_exc(),
            }})


class PluginsLoader(object):
    def __init__(self):
        self.skipped = []  # List[Tuple[name, reason]]

    @staticmethod
    def _is_valid_config(plugin_config):
        if not plugin_config:
            return False
        return bool(plugin_config.get("assets") and plugin_config.get("ports"))

    @staticmethod
    def _required_files_exist(directory):
        return (os.path.exists(os.path.join(directory, "main.py"))
                and os.path.exists(os.path.join(directory, "config.yaml")))

    @staticmethod
    def _load_config(directory):
        try:
            with open(os.path.join(directory, "config.yaml")) as handle:
                return yaml.safe_load(handle)
        except Exception:
            return {}

    def load_plugins(self, base_directory, enabled_plugins):
        # type: (str, list) -> List[Plugin]
        plugins = []
        for name in os.listdir(base_directory):
            if name not in enabled_plugins:
                continue
            directory = os.path.join(base_directory, name)
            if not os.path.isdir(directory):
                continue
            plugin = self.load_plugin(directory)
            if plugin:
                plugins.append(plugin)
        return plugins

    def load_plugin(self, directory):
        # type: (str) -> Plugin
        name = os.path.basename(directory)
        if not self._required_files_exist(directory):
            self.skipped.append((name, "missing main.py or config.yaml"))
            return None
        config = self._load_config(directory)
        if not self._is_valid_config(config):
            self.skipped.append((name, "invalid config (needs assets + ports)"))
            return None
        try:
            module = self._load_module(name, directory)
            return Plugin(name=name, config=config, plugin=module)
        except Exception as exc:
            logger.critical("failed to load plugin %s", name, exc_info=True)
            self.skipped.append((name, "import error: %r" % exc))
            return None

    @staticmethod
    def _load_module(name, directory):
        path = os.path.join(directory, "main.py")
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
