"""Tests unitarios de bifrost_backend.mount.disk_space: el aviso de poco disco para la caché de rclone."""

from __future__ import annotations

import shutil
import sys
from collections import namedtuple
from pathlib import Path

import pytest

from bifrost_backend.mount import disk_space

GB = 1024 ** 3
Usage = namedtuple("Usage", "total used free")


@pytest.fixture
def free(monkeypatch, tmp_path):
    """Fija los bytes libres que devuelve el disco y apunta la caché a una carpeta que existe."""
    monkeypatch.setattr(sys, "argv", ["main.py", "--cache-dir", str(tmp_path)])

    def set_free(n: int) -> None:
        monkeypatch.setattr(shutil, "disk_usage", lambda _p: Usage(500 * GB, 500 * GB - n, n))
    return set_free


def test_no_warning_with_enough_free_space(free):
    free(40 * GB)
    assert disk_space.low_disk_gb() is None


def test_warns_below_10_gb_and_gives_the_free_gb(free):
    free(6 * GB)
    assert disk_space.low_disk_gb() == pytest.approx(6.0)


def test_exactly_10_gb_does_not_warn(free):
    free(10 * GB)
    assert disk_space.low_disk_gb() is None


def test_no_warning_when_the_space_cannot_be_read(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", ["main.py", "--cache-dir", str(tmp_path)])

    def boom(_p):
        raise OSError("no")
    monkeypatch.setattr(shutil, "disk_usage", boom)
    assert disk_space.low_disk_gb() is None          # no se sabe: mejor no molestar al usuario


def test_cache_dir_given_to_the_app_wins(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--vfs-cache-mode", "full", "--cache-dir", "E:/cache"])
    assert disk_space.cache_dir() == Path("E:/cache")


def test_default_cache_dir_is_the_rclone_one_on_windows(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py"])
    monkeypatch.setattr(disk_space.platform, "system", lambda: "Windows")
    monkeypatch.setenv("LOCALAPPDATA", "C:/Users/u/AppData/Local")
    assert disk_space.cache_dir() == Path("C:/Users/u/AppData/Local") / "rclone"


def test_checks_the_first_existing_folder_when_the_cache_does_not_exist_yet(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(sys, "argv", ["main.py", "--cache-dir", str(tmp_path / "no" / "existe")])
    monkeypatch.setattr(shutil, "disk_usage", lambda p: seen.append(Path(p)) or Usage(1, 1, 50 * GB))
    assert disk_space.free_cache_bytes() == 50 * GB
    assert seen == [tmp_path]
