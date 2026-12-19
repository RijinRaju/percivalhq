import pytest


@pytest.fixture(autouse=True)
def isolated_percival_home(tmp_path, monkeypatch):
    """Keep licence tokens and the free-tier counter out of the real home folder."""
    monkeypatch.setenv("PERCIVAL_HOME", str(tmp_path / "percival-home"))


@pytest.fixture(autouse=True)
def isolated_percival_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("PERCIVAL_CACHE", str(tmp_path / "percival-cache"))
