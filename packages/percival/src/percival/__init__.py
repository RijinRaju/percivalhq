"""Installs the Percival security scanner. The code lives in the `percivalhq` package."""

# Up to 0.1.x this name was a Celery client that apps imported. Say what happened instead of failing
# later on a missing `percival.init`.
raise ImportError(
    "percival is now a security scanner and has nothing to import. Run it with `percival scan`. "
    'For the old Celery client, install "percival<0.2".'
)
