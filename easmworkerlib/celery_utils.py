"""STUB — real lib builds a configured Celery app + per-queue timeouts."""


class _LocalApp(object):
    """Minimal stand-in for a Celery app: ``.task`` is a pass-through."""

    def task(self, *args, **kwargs):
        def decorator(func):
            return func

        return decorator


def get_celery_worker(scan_id, queue_name):
    """Return ``(app, worker_name)``. Local app runs no broker."""
    return _LocalApp(), "%s_%s" % (scan_id, queue_name)


def get_worker_timeout(queue_name):
    """Task budget in seconds (matches the production 900 s map)."""
    return 900
