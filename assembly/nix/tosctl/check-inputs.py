#!/usr/bin/env python3
"""Hold the tosctl Nix package's inputs to their one list, assembly/nix/tosctl/inputs.json.

Four checks, all fail-closed:

1. The CI workflow's trigger paths are exactly the ones inputs.json implies: the Nix files,
   every source entry (directories as "dir/**"), the shielded material directories, the
   exclusions as negations, and the workflow itself. Editing docs or an unrelated contract
   does not start the VM run, and a new source entry cannot be left untriggered.
2. Every include_str!/include_bytes! target of the crates the package builds or tests
   resolves inside the package source. Only a string literal or
   concat!(env!("CARGO_MANIFEST_DIR"), "...") is resolved; any other expression is an error.
   A test-only include of a crate whose tests the package does not run must be listed in
   inputs.json "test_only_includes" with a reason; the list is checked for stale entries.
3. Every repository path that a build script of those crates, or a file it includes, names in a
   string literal is inside the package source. A path put together from several literals, or
   by a library that the build script calls, is not seen; the package build is the proof there.
4. material.sha256 lists exactly the files under the shielded material directories, each
   with the digest the checkout holds, so the material derivation that checks against it
   ships what the repository commits and nothing else.

With --red-control it takes the directory that only a shared build script file names out of the
list and requires the third check to refuse that.

usage: check-inputs.py [REPOSITORY_ROOT | --red-control]
"""

import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

RED_CONTROL = sys.argv[1:] == ["--red-control"]
ROOT = Path(
    sys.argv[1] if len(sys.argv) > 1 and not RED_CONTROL else Path(__file__).resolve().parents[3]
).resolve()
INPUTS = ROOT / "assembly/nix/tosctl/inputs.json"
MATERIAL_MANIFEST = ROOT / "assembly/nix/tosctl/material.sha256"
WORKFLOW = ROOT / ".github/workflows/tosctl-nixos.yml"
WORKSPACE = ROOT / "tosctl/src"
# include!, include_str! and include_bytes! all read a file at compile time; a #[path]
# attribute makes a module's source another file.
INCLUDE = re.compile(r"\binclude(?:_str|_bytes)?!\s*\(")
PATH_ATTRIBUTE = re.compile(r'#\[\s*path\s*=\s*"((?:[^"\\]|\\.)*)"\s*\]')
LITERAL = re.compile(r'\s*"((?:[^"\\]|\\.)*)"\s*\)')
PATH_LITERAL = re.compile(r'"([^"\\\n]*/[^"\\\n]*)"')
MANIFEST = re.compile(
    r'\s*concat!\s*\(\s*env!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)\s*\)'
)


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def material_directories(inputs):
    """The shielded material, by the name the store path uses: {name: repository path}."""
    return {k: v for k, v in inputs["shielded_material"].items() if k != "comment"}


def expected_paths(inputs):
    positive = list(inputs["nix_files"])
    for entry in inputs["source"]:
        positive.append(entry + "/**" if (ROOT / entry).is_dir() else entry)
    for entry in material_directories(inputs).values():
        positive.append(entry + "/**")
    positive.append(WORKFLOW.relative_to(ROOT).as_posix())
    negative = []
    for entry in inputs["exclude"]:
        negative.append("!" + entry + ("/**" if (ROOT / entry).is_dir() else ""))
    for entry in inputs["source"]:
        if (ROOT / entry).is_dir():
            negative += [f"!{entry}/**/*{suffix}" for suffix in inputs["exclude_suffixes"]]
    return positive, negative


def workflow_paths():
    lines = WORKFLOW.read_text().splitlines()
    starts = [i for i, line in enumerate(lines) if re.fullmatch(r"\s+paths: &inputs\s*", line)]
    require(len(starts) == 1, "workflow must define exactly one 'paths: &inputs' list")
    paths = []
    for line in lines[starts[0] + 1 :]:
        if re.fullmatch(r"\s+#.*", line):
            continue
        match = re.fullmatch(r"\s+- '([^']+)'\s*", line)
        if not match:
            break
        paths.append(match.group(1))
    require(paths, "the workflow 'paths: &inputs' list is empty")
    require(
        sum(1 for line in lines if re.fullmatch(r"\s+paths: \*inputs\s*", line)) == 1,
        "the push trigger must reuse the same '*inputs' list",
    )
    return paths


def check_workflow(inputs):
    positive, negative = expected_paths(inputs)
    actual = workflow_paths()
    split = next((i for i, path in enumerate(actual) if path.startswith("!")), len(actual))
    require(
        all(path.startswith("!") for path in actual[split:]),
        "workflow negations must follow every positive path",
    )
    require(
        sorted(actual[:split]) == sorted(positive),
        f"workflow positive paths differ from inputs.json:\n  expected {sorted(positive)}\n"
        f"  actual   {sorted(actual[:split])}",
    )
    require(
        sorted(actual[split:]) == sorted(negative),
        f"workflow negations differ from inputs.json:\n  expected {sorted(negative)}\n"
        f"  actual   {sorted(actual[split:])}",
    )
    return len(actual)


def covered(path, inputs):
    relative = path.relative_to(ROOT).as_posix()
    inside = any(relative == e or relative.startswith(e + "/") for e in inputs["source"])
    excluded = any(relative == e or relative.startswith(e + "/") for e in inputs["exclude"])
    suffix = any(relative.endswith(s) for s in inputs["exclude_suffixes"])
    return inside and not excluded and not suffix and path.exists()


def packages():
    """Packages reachable through local path dependencies, by name: workspace members and
    path dependencies outside the member list (for example a build-dependency)."""
    workspace = tomllib.loads((WORKSPACE / "Cargo.toml").read_text())
    shared = workspace.get("workspace", {}).get("dependencies", {})
    found, pending = {}, [WORKSPACE / member for member in workspace["workspace"]["members"]]
    seen = set()
    while pending:
        directory = pending.pop().resolve()
        if directory in seen:
            continue
        seen.add(directory)
        manifest = tomllib.loads((directory / "Cargo.toml").read_text())

        # A dependency of one platform stands in a table of its own.
        platforms = [manifest, *manifest.get("target", {}).values()]

        def local(table):
            names = set()
            for name, spec in (item for part in platforms for item in part.get(table, {}).items()):
                base = directory
                if isinstance(spec, dict) and spec.get("workspace"):
                    spec, base = shared.get(name, {}), WORKSPACE
                if isinstance(spec, dict) and "path" in spec:
                    names.add(spec.get("package", name))
                    pending.append(base / spec["path"])
            return names

        found[manifest["package"]["name"]] = {
            "directory": directory,
            "script": (directory / (manifest["package"].get("build") or "build.rs")).resolve(),
            # Optional path dependencies are kept: over-approximating the closure only adds
            # files to check, it cannot let one escape.
            "normal": local("dependencies") | local("build-dependencies"),
            "dev": local("dev-dependencies"),
        }
    return found


def closure(found, tested):
    """Packages compiled by `cargo build -p tosctl` plus `cargo test` of the tested ones."""
    built, tests, pending = set(), set(tested), ["tosctl", *tested]
    while pending:
        name = pending.pop()
        require(name in found, f"package {name} is not reachable by a local path")
        if name in built:
            continue
        built.add(name)
        pending += found[name]["normal"]
        if name in tests:
            pending += found[name]["dev"]
    return built, tests


def sources(package, tested):
    directory = package["directory"]
    targets = ["src"] + (["tests", "examples", "benches"] if tested else [])
    for path in [package["script"], *(directory / target for target in targets)]:
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from sorted(path.rglob("*.rs"))


def includes(path):
    text = path.read_text()
    for match in PATH_ATTRIBUTE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        if not text[: match.start()].rsplit("\n", 1)[-1].lstrip().startswith("//"):
            yield line, (path.parent / match.group(1)).resolve()
    for match in INCLUDE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        if text[: match.start()].rsplit("\n", 1)[-1].lstrip().startswith("//"):
            continue
        rest = text[match.end() :]
        literal = LITERAL.match(rest)
        manifest = MANIFEST.match(rest)
        if literal:
            yield line, (path.parent / literal.group(1)).resolve()
        elif manifest:
            yield line, None, manifest.group(1)
        else:
            yield line, False


def named_paths(script, directory):
    """(file, line, path) for every existing repository path that a build script, or a Rust file
    it takes in, names in a string literal, seen from the crate or from the repository root."""
    queue, visited = [script], set()
    while queue:
        source = queue.pop()
        if source in visited or not source.is_file():
            continue
        visited.add(source)
        queue += [target[0] for _, *target in includes(source) if target[0]]
        for number, line in enumerate(source.read_text().splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for literal in PATH_LITERAL.findall(line):
                for base in (directory, ROOT):
                    path = (base / literal.lstrip("/")).resolve()
                    if path.is_relative_to(ROOT) and path.exists():
                        yield source, number, path


def inside_cfg_test_block(path, line):
    """True when `line` lies inside an item marked `#[cfg(test)]` and opened by `mod NAME {`."""
    lines = path.read_text().splitlines()
    for index, text in enumerate(lines):
        if text.strip() != "#[cfg(test)]" or index + 1 >= len(lines):
            continue
        if not re.fullmatch(r"\s*(pub(\(crate\))?\s+)?mod\s+\w+\s*\{\s*", lines[index + 1]):
            continue
        depth, start = 0, index + 1
        for end in range(start, len(lines)):
            depth += lines[end].count("{") - lines[end].count("}")
            if depth == 0:
                if start < line - 1 <= end:
                    return True
                break
    return False


def module_file(declaring, name):
    """The file a `mod NAME;` in `declaring` loads, per the Rust module path rules."""
    base = declaring.parent
    if declaring.name not in ("lib.rs", "main.rs", "mod.rs"):
        base = base / declaring.stem
    for candidate in (base / f"{name}.rs", base / name / "mod.rs"):
        if candidate.is_file():
            return candidate.resolve()
    return None


class References:
    """Every place that makes another file compile: `mod NAME;`, `#[path = ...] mod` and
    include!/include_str!/include_bytes!. A line is test-only when it lies in a
    #[cfg(test)] module, or when every reference to its file is itself test-only."""

    def __init__(self, files):
        self.by_target = {}
        for source in files:
            lines = source.read_text().splitlines()
            for index, text in enumerate(lines):
                previous = lines[index - 1].strip() if index else ""
                declared = re.fullmatch(r"\s*(?:pub(?:\(crate\))?\s+)?mod\s+(\w+)\s*;\s*", text)
                if declared and not previous.startswith("#[path"):
                    target = module_file(source, declared.group(1))
                    if target:
                        self.add(target, source, index + 1, previous == "#[cfg(test)]")
            for line, *target in includes(source):
                if target and target[0]:
                    before = lines[line - 2].strip() if line >= 2 else ""
                    self.add(target[0], source, line, before == "#[cfg(test)]")

    def add(self, target, source, line, marked):
        self.by_target.setdefault(target.resolve(), []).append((source.resolve(), line, marked))

    def test_only_line(self, source, line, seen=frozenset()):
        return inside_cfg_test_block(source, line) or self.test_only_file(source, seen)

    def test_only_file(self, path, seen=frozenset()):
        path = path.resolve()
        if path in seen:
            return False
        references = self.by_target.get(path, [])
        return bool(references) and all(
            marked or self.test_only_line(source, line, seen | {path})
            for source, line, marked in references
        )


def check_includes(inputs):
    found = packages()
    built, tested = closure(found, inputs["tested_packages"])
    allowed = {(a["file"], a["target"]): a for a in inputs.get("test_only_includes", [])}
    used, failures, count, pending, scanned = set(), [], 0, [], {}
    for name in sorted(built):
        package = found[name]
        manifest = package["directory"] / "Cargo.toml"
        require(
            covered(manifest, inputs),
            f"local dependency manifest {manifest.relative_to(ROOT)} is not in the package source",
        )
        for source, line, path in named_paths(package["script"], package["directory"]):
            # A directory above listed files is only a base that the script joins more to.
            if not covered(path, inputs) and not any(
                (ROOT / entry).is_relative_to(path) for entry in inputs["source"]
            ):
                failures.append(
                    f"{source.relative_to(ROOT)}:{line}: {path.relative_to(ROOT)}, named by the "
                    f"build script of {name}, is not in the package source"
                )
        queue, visited = list(sources(package, name in tested)), set()
        while queue:
            source = queue.pop(0).resolve()
            if source in visited or not source.is_file():
                continue
            visited.add(source)
            scanned.setdefault(package["directory"], set()).add(source)
            for line, *target in includes(source):
                count += 1
                where = f"{source.relative_to(ROOT)}:{line}"
                if target == [False]:
                    failures.append(f"{where}: include argument is not a literal path")
                    continue
                if target[0] is None:
                    resolved = (package["directory"] / target[1].lstrip("/")).resolve()
                else:
                    resolved = target[0]
                require(resolved.is_relative_to(ROOT), f"{where}: include outside the repository")
                if resolved.suffix == ".rs":
                    queue.append(resolved)
                if covered(resolved, inputs):
                    continue
                key = (source.relative_to(ROOT).as_posix(), resolved.relative_to(ROOT).as_posix())
                if key in allowed and name not in tested:
                    used.add(key)
                    pending.append((source, line, where, package["directory"]))
                    continue
                failures.append(f"{where}: {key[1]} is not in the package source")
    # Resolved over every Rust file of the crate plus the files the scan followed into.
    for source, line, where, directory in pending:
        files = set(p.resolve() for p in directory.rglob("*.rs")) | scanned.get(directory, set())
        if not References(files).test_only_line(source, line):
            failures.append(f"{where}: allow-listed include is not test-only code")
    stale = sorted(set(allowed) - used)
    require(not stale, f"test_only_includes entries no longer needed: {stale}")
    require(not failures, "uncovered files:\n  " + "\n  ".join(failures))
    return len(built), count


def check_material(inputs):
    """material.sha256 names every file under the material directories, by the store path's
    layout (<name>/<file>), with the digest the checkout holds, and nothing else."""
    expected = {}
    for name, relative in material_directories(inputs).items():
        directory = ROOT / relative
        require(directory.is_dir(), f"material directory {relative} is missing")
        for file in sorted(directory.rglob("*")):
            if file.is_file():
                digest = hashlib.sha256(file.read_bytes()).hexdigest()
                expected[f"{name}/{file.relative_to(directory).as_posix()}"] = digest
    require(expected, "the material directories hold no files")
    listed = {}
    for number, line in enumerate(MATERIAL_MANIFEST.read_text().splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        require(match, f"material.sha256:{number}: not '<sha256>  <path>': {line!r}")
        require(match.group(2) not in listed, f"material.sha256:{number}: {match.group(2)} twice")
        listed[match.group(2)] = match.group(1)
    missing = sorted(set(expected) - set(listed))
    unexpected = sorted(set(listed) - set(expected))
    differing = sorted(p for p in set(listed) & set(expected) if listed[p] != expected[p])
    require(not missing, f"material.sha256 lacks committed files: {missing}")
    require(not unexpected, f"material.sha256 lists files the checkout lacks: {unexpected}")
    require(not differing, f"material.sha256 digests differ from the checkout: {differing}")
    return len(listed)


def red_control(inputs):
    missing = "third-party/bitcoin-sha256"
    inputs["source"].remove(missing)
    try:
        check_includes(inputs)
    except Failure as error:
        if f"{missing}, named by the build script of tos_vm," in str(error):
            print(f"TOSCTL_NIX_INPUTS_RED_CONTROL_OK: a source without {missing} is refused")
            return 0
        raise
    raise Failure(f"a source without {missing} passed")


def main():
    inputs = json.loads(INPUTS.read_text())
    try:
        if RED_CONTROL:
            return red_control(inputs)
        paths = check_workflow(inputs)
        crates, count = check_includes(inputs)
        files = check_material(inputs)
    except Failure as error:
        print(f"TOSCTL_NIX_INPUTS_FAILED: {error}", file=sys.stderr)
        return 1
    print(
        f"TOSCTL_NIX_INPUTS_OK: {paths} workflow paths, {crates} crates, {count} embedded files, "
        f"{files} material files"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
