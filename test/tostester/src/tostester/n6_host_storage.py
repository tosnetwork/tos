"""Identify the block devices actually backing an N6 validator database."""

import os
import re
from pathlib import Path
from typing import Any


def _block_topology(device: Path, sysfs: Path) -> dict[str, dict[str, object]]:
    pending = [device]
    seen: set[Path] = set()
    topology: dict[str, dict[str, object]] = {}
    while pending:
        block = pending.pop().resolve(strict=True)
        if block in seen:
            continue
        seen.add(block)
        dependencies = (
            [block.parent] if (block / "partition").exists() else list((block / "slaves").iterdir())
        )
        pending.extend(dependencies)
        number = (block / "dev").read_text().strip()
        row: dict[str, object] = {
            "device": block.name,
            "backing": sorted((dep / "dev").read_text().strip() for dep in dependencies),
        }
        if not dependencies:
            row.update(_describe_leaf(block, sysfs))
        topology[number] = row
    return topology


def _describe_leaf(block: Path, sysfs: Path) -> dict[str, str | int | None]:
    controller = block.parent.name
    transport = None
    if re.fullmatch(r"nvme\d+", controller):
        path = sysfs / "class/nvme" / controller
        if path.resolve(strict=True) == block.parent:
            transport = (path / "transport").read_text().strip()
    sequence = block / "diskseq"
    return {
        "transport": transport,
        "rotational": (block / "queue/rotational").read_text().strip(),
        "diskseq": int(sequence.read_text()) if sequence.exists() else None,
    }


def linux_validator_storage(pid: int) -> dict[str, object]:
    """Read the live process's database argument and its filesystem device without writes."""
    process = Path(f"/proc/{pid}")
    try:
        if not (process / "ns/mnt").samefile("/proc/self/ns/mnt") or not (
            process / "root"
        ).samefile("/"):
            raise ValueError("validator has a different mount namespace or process root")
        args = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        flags = [index for index, arg in enumerate(args) if arg in (b"--db", b"-D")]
        if len(flags) != 1 or flags[0] + 1 >= len(args):
            raise ValueError("validator launch has no unambiguous database argument")
        argument = args[flags[0] + 1]
        if not argument or argument.startswith(b"-"):
            raise ValueError("validator database argument is empty")
        path = ((process / "cwd") / os.fsdecode(argument)).resolve(strict=True)
        if not path.is_dir():
            raise ValueError("validator database argument does not name a directory")
        backing = path.stat().st_dev
        device_number = f"{os.major(backing)}:{os.minor(backing)}"
        sysfs = Path("/sys")
        return {
            "database_path": os.fspath(path),
            "filesystem_device": device_number,
            "block_topology": _block_topology(sysfs / "dev/block" / device_number, sysfs),
        }
    except (OSError, ValueError) as error:
        return {"unavailable": str(error)}


def verify_nvme_storage(evidence: Any) -> dict[str, object]:
    if not isinstance(evidence, dict) or not isinstance(evidence.get("database_path"), str):
        raise ValueError("live validator database storage is unobserved")
    path, backing = evidence["database_path"], evidence.get("filesystem_device")
    if (
        not Path(path).is_absolute()
        or not isinstance(backing, str)
        or not re.fullmatch(r"\d+:\d+", backing)
    ):
        raise ValueError("invalid validator database filesystem identity")
    topology = evidence.get("block_topology")
    if not isinstance(topology, dict) or backing not in topology:
        raise ValueError("validator database is missing its filesystem backing device")
    active: set[str] = set()
    checked: set[str] = set()
    leaves = {}

    def visit(number: str) -> None:
        if number in active:
            raise ValueError("cycle in validator database block topology")
        if number in checked:
            return
        row = topology.get(number)
        if not isinstance(row, dict) or not isinstance(row.get("backing"), list):
            raise ValueError("missing dependency in validator database block topology")
        active.add(number)
        if row["backing"]:
            for dependency in row["backing"]:
                if not isinstance(dependency, str) or not re.fullmatch(r"\d+:\d+", dependency):
                    raise ValueError("invalid device number in validator database block topology")
                visit(dependency)
        else:
            name = row.get("device")
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"nvme\d+n\d+", name)
                or row.get("transport") != "pcie"
                or row.get("rotational") != "0"
            ):
                raise ValueError(
                    "validator database is not backed by observed local PCIe NVMe SSDs"
                )
            leaves[number] = name
        active.remove(number)
        checked.add(number)

    visit(backing)
    if checked != topology.keys():
        raise ValueError("validator database block topology has disconnected devices")
    return {"database_path": path, "filesystem_device": backing, "backing_devices": leaves}
