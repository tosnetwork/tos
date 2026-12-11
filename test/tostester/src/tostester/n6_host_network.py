"""Record the configured validator peer routes and their physical Linux links."""

import json
import re
import subprocess
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any


def _interface_tree(name: str, interfaces: dict[str, Any]) -> None:
    if name in interfaces:
        return
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", name) or name in (".", ".."):
        raise ValueError("invalid network interface name")
    path = Path("/sys/class/net") / name
    children = sorted(entry.name for entry in (p.resolve() for p in path.glob("lower_*")))
    evidence: dict[str, object] = {"lower": children}
    interfaces[name] = evidence
    if children:
        for child in children:
            _interface_tree(child, interfaces)
    else:
        evidence["physical"] = (path / "device").exists()
        evidence["ifindex"] = int((path / "ifindex").read_text())
        evidence["operstate"] = (path / "operstate").read_text().strip()
        evidence["duplex"] = linux_link_duplex(path)
        try:
            evidence["speed_mbps"] = int((path / "speed").read_text().strip())
        except (OSError, ValueError):
            evidence["speed_mbps"] = None


def linux_link_duplex(path: Path) -> str | None:
    try:
        value = (path / "duplex").read_text().strip().lower()
    except OSError:
        return None
    return value if value in ("full", "half") else None


def linux_validator_links(pid: int, source: str, peers: list[str]) -> dict[str, object]:
    """Use local routing and sysfs reads in the validator's network namespace."""
    try:
        namespace = Path(f"/proc/{pid}/ns/net")
        if not namespace.samefile("/proc/self/ns/net"):
            raise ValueError("validator has a different network namespace")
        source = str(IPv4Address(source))
        routes = {}
        interfaces: dict[str, Any] = {}
        for peer in peers:
            peer = str(IPv4Address(peer))
            command = ["ip", "-j", "-4", "route", "get", peer, "from", source]
            rows = json.loads(subprocess.check_output(command, timeout=2))
            if (
                not isinstance(rows, list)
                or len(rows) != 1
                or not isinstance(rows[0], dict)
                or not isinstance(rows[0].get("dev"), str)
            ):
                raise ValueError(f"validator has no single IPv4 route to {peer}")
            routes[peer] = rows[0]
            _interface_tree(rows[0]["dev"], interfaces)
        return {"source": source, "peer_routes": routes, "interfaces": interfaces}
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"unavailable": str(error)}


def verify_validator_links(
    evidence: Any, source: str, peers: set[str], minimum_mbps: int
) -> dict[str, int]:
    if not isinstance(evidence, dict) or evidence.get("source") != source:
        raise ValueError("live validator peer routes are unobserved")
    routes, interfaces = evidence.get("peer_routes"), evidence.get("interfaces")
    if (
        not peers
        or not isinstance(routes, dict)
        or routes.keys() != peers
        or not isinstance(interfaces, dict)
    ):
        raise ValueError("validator peer routes do not cover the approved IPv4 roster")
    active: set[str] = set()
    checked: set[str] = set()
    links = {}

    def visit(name: str) -> None:
        if name in active:
            raise ValueError("cycle in validator route interface topology")
        if name in checked:
            return
        row = interfaces.get(name)
        if not isinstance(row, dict) or not isinstance(row.get("lower"), list):
            raise ValueError("missing interface in validator route topology")
        active.add(name)
        if row["lower"]:
            for child in row["lower"]:
                if not isinstance(child, str):
                    raise ValueError("invalid lower interface in validator route topology")
                visit(child)
        else:
            speed = row.get("speed_mbps")
            if (
                row.get("physical") is not True
                or row.get("operstate") != "up"
                or type(speed) is not int
                or speed < minimum_mbps
            ):
                raise ValueError(
                    f"validator peer route lacks a live physical link at {minimum_mbps} Mbps"
                )
            links[name] = speed
        active.remove(name)
        checked.add(name)

    for peer, route in routes.items():
        if (
            not isinstance(route, dict)
            or route.get("dst") != peer
            or route.get("from") != source
            or route.get("type", "unicast") != "unicast"
            or not isinstance(route.get("dev"), str)
        ):
            raise ValueError(f"unexpected route from {source} to {peer}")
        visit(route["dev"])
    if checked != interfaces.keys():
        raise ValueError("validator route topology has disconnected interfaces")
    return links
