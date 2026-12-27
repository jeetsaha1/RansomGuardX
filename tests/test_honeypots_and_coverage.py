"""Tests for hardened honeypots (P-05) and endpoint coverage inventory (RGX-T4)."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from src.runtime.coverage import build_coverage_inventory
from src.runtime.honeypots import HoneypotManager


class _FakePsutilPartitions:
    def __init__(self, partitions: list[SimpleNamespace]) -> None:
        self._partitions = partitions

    def disk_partitions(self, all: bool = True):
        return list(self._partitions)


def test_honeypots_are_randomized_and_never_copy_user_data(tmp_path: Path) -> None:
    secret_user_file = tmp_path / "private_tax_return.txt"
    secret_marker = b"SUPER_SECRET_USER_SSN_123_45_6789"
    secret_user_file.write_bytes(secret_marker)

    manager = HoneypotManager()
    deployed = manager.deploy(tmp_path, count=3)

    assert len(deployed) == 3
    names = [Path(rec.path).name for rec in deployed]
    assert len(set(names)) == 3
    assert all(not name.startswith("~budget_2024_") for name in names)

    for rec in deployed:
        path = Path(rec.path)
        assert path.exists()
        assert manager.is_honeypot(path)
        assert secret_marker not in path.read_bytes()

    # Calling deploy again for the same folder should be idempotent.
    deployed_again = manager.deploy(tmp_path, count=3)
    assert len(deployed_again) == 3
    assert manager.status()["deployed_count"] == 3


def test_honeypot_integrity_detects_modification_and_deletion(tmp_path: Path) -> None:
    manager = HoneypotManager()
    deployed = manager.deploy(tmp_path, count=2)
    assert manager.verify_integrity() == []

    first_path = Path(deployed[0].path)
    second_path = Path(deployed[1].path)

    # Modify first canary and delete second canary.
    first_path.write_bytes(b"encrypted_garbage_payload_0000")
    second_path.unlink()

    findings = manager.verify_integrity()
    statuses = {Path(item["path"]).name: item["status"] for item in findings}
    assert statuses == {
        first_path.name: "modified",
        second_path.name: "deleted",
    }
    assert manager.status()["tamper_events_detected"] == 2


def test_coverage_inventory_reports_monitored_and_unmonitored_locations(
    tmp_path: Path,
) -> None:
    watched_docs = tmp_path / "Documents"
    watched_docs.mkdir()
    missing_watch = tmp_path / "MissingFolder"

    fake_home = tmp_path / "Home"
    fake_home.mkdir()
    unwatched_onedrive = fake_home / "OneDrive"
    unwatched_onedrive.mkdir()
    watched_dropbox = fake_home / "Dropbox"
    watched_dropbox.mkdir()

    fake_psutil = _FakePsutilPartitions(
        [
            SimpleNamespace(
                device="C:\\", mountpoint=str(tmp_path), fstype="NTFS", opts="rw,fixed"
            ),
            SimpleNamespace(
                device="E:\\",
                mountpoint=str(tmp_path / "USB_Drive"),
                fstype="FAT32",
                opts="rw,removable",
            ),
            SimpleNamespace(
                device=r"\\fileserver\shared",
                mountpoint=r"\\fileserver\shared",
                fstype="smb",
                opts="rw,remote",
            ),
        ]
    )

    inventory = build_coverage_inventory(
        watch_paths=[watched_docs, watched_dropbox, missing_watch],
        psutil_module=fake_psutil,
        home_dir=fake_home,
    )

    assert inventory["has_unmonitored_risk"] is True
    assert "monitored locations" in inventory["scope_statement"]

    monitored_paths = {item["path"]: item for item in inventory["monitored"]}
    unmonitored_paths = {item["path"]: item for item in inventory["unmonitored"]}

    assert str(watched_docs) in monitored_paths
    assert monitored_paths[str(watched_docs)]["category"] == "local_path"

    assert str(watched_dropbox) in monitored_paths
    assert monitored_paths[str(watched_dropbox)]["category"] == "cloud_sync"
    assert "sync_pause" in monitored_paths[str(watched_dropbox)]["playbook_actions"]

    assert str(missing_watch) in unmonitored_paths
    assert unmonitored_paths[str(missing_watch)]["reason"] == "configured_path_missing"

    assert str(unwatched_onedrive) in unmonitored_paths
    assert unmonitored_paths[str(unwatched_onedrive)]["category"] == "cloud_sync"
    assert "sync_pause" in unmonitored_paths[str(unwatched_onedrive)]["playbook_actions"]

    assert str(tmp_path / "USB_Drive") in unmonitored_paths
    assert unmonitored_paths[str(tmp_path / "USB_Drive")]["category"] == "removable_drive"

    assert r"\\fileserver\shared" in unmonitored_paths
    assert unmonitored_paths[r"\\fileserver\shared"]["category"] == "network_share"
    assert (
        "share_session_containment"
        in unmonitored_paths[r"\\fileserver\shared"]["playbook_actions"]
    )

    by_cat = inventory["summary"]["by_category"]
    assert by_cat["local_path"]["monitored"] == 1
    assert by_cat["cloud_sync"]["monitored"] == 1
    assert by_cat["cloud_sync"]["unmonitored"] == 1
    assert by_cat["removable_drive"]["unmonitored"] == 1
    assert by_cat["network_share"]["unmonitored"] == 1