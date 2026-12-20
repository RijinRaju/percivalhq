import pytest


@pytest.fixture(autouse=True)
def isolated_percival_home(tmp_path, monkeypatch):
    """Keep the install id and telemetry settings out of the real home folder, and send no usage counts."""
    monkeypatch.setenv("PERCIVAL_HOME", str(tmp_path / "percival-home"))
    monkeypatch.setenv("PERCIVAL_TELEMETRY", "0")
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)


@pytest.fixture(autouse=True)
def isolated_percival_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("PERCIVAL_CACHE", str(tmp_path / "percival-cache"))
