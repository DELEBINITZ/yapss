"""YAPSS orchestrator — recon once, select, run crash-isolated with timeouts.

Hardening over the original:
  - One fingerprint recon pass per asset; eligibility is asset-type ∩ open-port
    ∩ (optional) technology.
  - Each plugin runs in its own process with a per-check timeout + a global
    wall-clock budget; a hung plugin is terminated, not awaited forever.
  - The result queue is drained by polling until idle (never via the
    documented-unreliable ``Queue.empty()``), and every started plugin ends up
    with an entry (its result, or a recorded error) so nothing silently vanishes.
  - ``degraded`` is True when recon could not reach the asset (dead egress —
    the confirmed outage), independent of the request-ratio floor, OR when the
    parent-side request failure ratio crosses the configured threshold.
"""
import logging
import multiprocessing
import queue as _stdq
import time
from typing import List

from common import fingerprint, http_client
from loader import Plugin, PluginsLoader

try:
    from engine.runner import run_templates
except Exception:  # pragma: no cover - engine optional
    run_templates = None

logger = logging.getLogger(__name__)


def _ctx():
    # fork avoids pickling the importlib-loaded plugin module into the child.
    try:
        return multiprocessing.get_context("fork")
    except ValueError:  # pragma: no cover - non-fork platforms
        return multiprocessing.get_context()


class YAPSS(object):
    def __init__(self, config):
        self.config = config or {}
        self._loader = PluginsLoader()
        pcfg = self.config.get("plugins", {})
        self.plugins = self._loader.load_plugins(
            pcfg.get("plugins_dir", "plugins"),
            pcfg.get("enabled_plugins", []),
        )

    @property
    def skipped(self):
        return self._loader.skipped

    def _eligible_plugins(self, asset_type, open_ports, technologies):
        # type: (str, list, list) -> List[Plugin]
        eligible = []
        for plugin in self.plugins:
            if asset_type not in plugin.config.get("assets", []):
                continue
            if not any(p in plugin.config.get("ports", []) for p in open_ports):
                continue
            techs = plugin.config.get("technologies")
            if techs and not any(t in (technologies or []) for t in techs):
                continue
            eligible.append(plugin)
        return eligible

    def _run_plugins(self, eligible, asset, open_ports, deadline, per_check, runtime_config):
        findings = {}
        ctx = _ctx()
        result_queue = ctx.Queue()
        started = []
        try:
            for plugin in eligible:
                if time.time() >= deadline:
                    logger.warning("global budget exhausted; skipping %s", plugin.name)
                    findings.setdefault(plugin.name, {"error": "skipped: global budget exhausted"})
                    continue
                proc = ctx.Process(target=plugin.run,
                                   args=(asset, open_ports, result_queue, runtime_config))
                proc.start()
                started.append((plugin.name, proc))

            for name, proc in started:
                remaining = deadline - time.time()
                timeout = per_check if remaining > per_check else max(0.1, remaining)
                proc.join(timeout=timeout)
                if proc.is_alive():
                    proc.terminate()
                    proc.join(5)
                    logger.warning("plugin %s exceeded timeout; terminated", name)

            idle = 0
            while idle < 3:  # drain until ~0.3s of consecutive idle, not Queue.empty()
                try:
                    findings.update(result_queue.get(timeout=0.1))
                    idle = 0
                except _stdq.Empty:
                    idle += 1
        finally:
            # Guarantee no child outlives the scan, even on SoftTimeLimitExceeded.
            for _name, proc in started:
                if proc.is_alive():
                    proc.terminate()

        for name, _proc in started:
            findings.setdefault(name, {"error": "no result (timeout/crash/lost)"})
        return findings

    def run_scan(self, asset, asset_type, open_ports, scan_id="local"):
        cfg = self.config
        session = http_client.get_session(cfg)
        accounting = http_client.RequestAccounting()

        fp = fingerprint.fingerprint(asset, open_ports, session, accounting, scan_id, cfg)
        technologies = fp.technologies
        degraded = bool(fp.recon_failed)

        runner_cfg = cfg.get("runner", {})
        per_check = runner_cfg.get("per_check_timeout", 30)
        deadline = time.time() + runner_cfg.get("global_budget", 840)

        # Runtime config threaded into every plugin so it uses the egress proxy,
        # the real scan id, and the configured OOB client — not a bare session.
        runtime_config = {
            "http": cfg.get("http", {}),
            "interactsh": cfg.get("interactsh", {}),
            "kev_epss": cfg.get("kev_epss"),
            "_scan_id": scan_id,
        }

        eligible = self._eligible_plugins(asset_type, open_ports, technologies)
        findings = self._run_plugins(eligible, asset, open_ports, deadline, per_check, runtime_config)

        if cfg.get("engine", {}).get("enabled") and run_templates is not None:
            for finding in run_templates(asset, open_ports, technologies, session,
                                         accounting, scan_id, cfg, deadline=deadline):
                findings[finding["issue_name"]] = finding

        eh = cfg.get("egress_health", {})
        if (accounting.total() >= eh.get("min_requests", 5)
                and accounting.fail_ratio() >= eh.get("fail_ratio", 0.8)):
            degraded = True

        return {
            "findings": findings,
            "degraded": degraded,
            "skipped": list(self._loader.skipped),
            "technologies": technologies,
        }
