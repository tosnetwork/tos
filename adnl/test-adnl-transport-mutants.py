#!/usr/bin/env python3
"""Red controls for test-adnl-transport.py.

Each mutant removes or weakens one property of tos-adnl-transport.cpp and
names the test case that must then fail. The script builds the unmutated
source and every mutant with the exact compile and link commands the build
directory uses (nothing in the source tree is touched), checks that the
unmutated binary passes every named case (green control), and that every
mutant fails its case (red control). A mutant whose text is not found
exactly once, or that does not compile, is an error, never a red result.

Usage: test-adnl-transport-mutants.py --build-dir BUILD [--jobs N] [--only NAME ...]
"""

import argparse
import concurrent.futures
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "tos-adnl-transport.cpp")
TEST = os.path.join(HERE, "test-adnl-transport.py")
OBJECT = "adnl/CMakeFiles/tos-adnl-transport.dir/tos-adnl-transport.cpp.o"
TARGET = "adnl/tos-adnl-transport"

# (name, case that must fail, exact text, replacement[, occurrences])
MUTANTS = [
    (
        "discard-answers",
        "stranger",
        'it->second.promise.set_error(td::Status::Error(ErrorCode::notready, "discarded"));',
        'it->second.promise.set_value(td::BufferSlice{"x"});',
    ),
    (
        "forward-other-domains",
        "stranger",
        "adnl_, &adnl::Adnl::subscribe, local_id_, kDeliverDomain.str(),",
        'adnl_, &adnl::Adnl::subscribe, local_id_, std::string("tos.o"),',
    ),
    (
        "incoming-ttl-30s",
        "stranger",
        "constexpr double kIncomingTtlSeconds = 13.0;",
        "constexpr double kIncomingTtlSeconds = 30.0;",
    ),
    (
        "key-mode-unchecked",
        "bad_identity",
        "st.st_uid != ::geteuid() || (st.st_mode & 077) != 0) {\n    ::close(fd);",
        "st.st_uid != ::geteuid()) {\n    ::close(fd);",
    ),
    (
        "key-size-unchecked",
        "bad_identity",
        "if (static_cast<size_t>(st.st_size) != kKeyFileBytes) {",
        "if (false) {",
    ),
    (
        "key-symlink-followed",
        "bad_identity",
        "O_RDONLY | O_NOFOLLOW | O_CLOEXEC",
        "O_RDONLY | O_CLOEXEC",
    ),
    (
        "key-type-unchecked",
        "bad_identity",
        "if (!key.compute_public_key().is_ed25519()) {",
        "if (false) {",
    ),
    (
        "socket-dir-unchecked",
        "bad_identity",
        "if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 077) != 0) {",
        "if (!S_ISDIR(st.st_mode)) {",
    ),
    (
        "key-created-0644",
        "identity",
        "O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)",
        "O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644)",
    ),
    ("socket-not-chmod", "identity", "::chmod(path.c_str(), 0600) != 0 || ", ""),
    (
        "timeout-unmapped",
        "timeout",
        'status.code() == ErrorCode::timeout ? td::Slice("timeout") : td::Slice("unavailable")',
        'td::Slice("unavailable")',
    ),
    (
        "ping-timeout-ignored",
        "timeout",
        "td::Timestamp::in(static_cast<double>(timeout_ms) / 1000.0),\n"
        "                            create_serialize_tl_object<tos_api::adnl_ping>(value));",
        "td::Timestamp::in(4.0),\n"
        "                            create_serialize_tl_object<tos_api::adnl_ping>(value));",
    ),
    (
        "rldp-mtu-envelope-only",
        "rldp_max",
        "constexpr td::uint64 kRldpMtu = kMaxSendBody + 1024;",
        "constexpr td::uint64 kRldpMtu = kMaxEnvelope;",
    ),
    (
        "rldp-answer-wrapper-missing",
        "rldp_max",
        "max_answer + kRldpAnswerWrapper);",
        "max_answer);",
    ),
    (
        "send-bound-off-by-one",
        "rldp_max",
        "constexpr size_t kMaxSendBody = sizeof(kDeliverDomainBytes) + kMaxEnvelope;",
        "constexpr size_t kMaxSendBody = sizeof(kDeliverDomainBytes) + kMaxEnvelope + 1;",
    ),
    (
        "inbound-channel-not-reused",
        "hello",
        "if (channel.second.inbound && channel.second.peer == entry.peer) {",
        "if (false) {",
    ),
    (
        "pong-value-wrong",
        "dial_ping",
        "create_serialize_tl_object<tos_api::adnl_pong>(ping->value_)",
        "create_serialize_tl_object<tos_api::adnl_pong>(ping->value_ + 1)",
    ),
    (
        "peer-key-echoes-local",
        "keepalive",
        '"\\",\\"peer_adnl_key\\":\\"" + key_hex(node.ok().pub_id())',
        '"\\",\\"peer_adnl_key\\":\\"" + local_key_hex()',
    ),
    (
        "channels-survive-connection",
        "reconnect",
        "pending_.clear();\n    channels_.clear();",
        "pending_.clear();",
    ),
    (
        "close-closes-all",
        "channels",
        "if (channels_.erase(handle) > 0) {",
        "if (!channels_.empty()) {\n      channels_.clear();",
    ),
    (
        "duplicate-keys-accepted",
        "conformance",
        "value.type() != td::JsonValue::Type::Object || has_duplicate_keys(value)",
        "value.type() != td::JsonValue::Type::Object",
    ),
    ("unknown-fields-accepted", "conformance", "obj.field_values_.size() != 4 || ", ""),
    (
        "base64-not-canonical",
        "conformance",
        "auto r = td::base64_decode(text);",
        "auto r = td::base64url_decode(text);",
    ),
    (
        "second-connection-accepted",
        "conformance",
        "if (hub->current) {\n        // one control connection",
        "if (false) {\n        // one control connection",
    ),
    ("public-policy-open", "conformance", ": is_public_unicast_ipv4(addr);", ": true;"),
    (
        "per-peer-incoming-5",
        "bounded",
        "per_peer >= kMaxIncomingPerPeer",
        "per_peer >= kMaxIncomingPerPeer + 1",
    ),
    (
        "channels-65",
        "bounded",
        'if (channels_.size() >= kMaxChannels) {\n      reply_error(id, "capacity");',
        'if (channels_.size() >= kMaxChannels + 1) {\n      reply_error(id, "capacity");',
    ),
    # a pong only to a peer the driver chose
    (
        "ping-answers-everyone",
        "stranger_ping",
        "if (gen_ == 0 || !peer_admitted(src)) {",
        "if (false) {",
    ),
    (
        "dial-not-admitted",
        "stranger_ping",
        "Channel{peer, std::move(peer_full), inbound, !inbound}",
        "Channel{peer, std::move(peer_full), inbound, false}",
    ),
    (
        "answer-does-not-admit",
        "dial_ping",
        "channel->second.admitted = true;",
        "",
    ),
    (
        "socket-ancestors-unchecked",
        "bad_identity",
        'return td::Status::Error("a directory above the socket directory can be replaced by another user");',
        "continue;",
    ),
    # the bound is checked by ping, query/send and reset alike
    (
        "outstanding-65",
        "bounded",
        "if (pending_.size() >= kMaxOutstanding) {",
        "if (pending_.size() >= kMaxOutstanding + 1) {",
        3,
    ),
]


def occurrences(mutant):
    return mutant[4] if len(mutant) > 4 else 1


def build_commands(build_dir):
    with open(os.path.join(build_dir, "compile_commands.json")) as f:
        entries = json.load(f)
    compile_cmd = None
    for entry in entries:
        if os.path.realpath(entry["file"]) == os.path.realpath(SOURCE):
            compile_cmd = entry.get("arguments") or shlex.split(entry["command"])
            break
    if compile_cmd is None:
        raise SystemExit("tos-adnl-transport.cpp is not in compile_commands.json")
    # the build may wrap the compiler in a cache; mutants compile directly
    while compile_cmd and os.path.basename(compile_cmd[0]) in ("ccache", "sccache"):
        compile_cmd = compile_cmd[1:]
    out = (
        subprocess.run(
            ["ninja", "-C", build_dir, "-t", "commands", TARGET],
            check=True,
            capture_output=True,
            text=True,
        )
        .stdout.strip()
        .splitlines()
    )
    link_line = out[-1]
    if OBJECT not in link_line or f"-o {TARGET}" not in link_line:
        raise SystemExit(f"unexpected link command: {link_line[:200]}")
    return compile_cmd, link_line


def build(build_dir, compile_cmd, link_line, source_text, workdir):
    os.makedirs(workdir, exist_ok=True)
    src = os.path.join(workdir, "tos-adnl-transport.cpp")
    obj = os.path.join(workdir, "tos-adnl-transport.cpp.o")
    exe = os.path.join(workdir, "tos-adnl-transport")
    with open(src, "w") as f:
        f.write(source_text)
    args = []
    skip = False
    for i, arg in enumerate(compile_cmd):
        if skip:
            skip = False
            continue
        if arg == "-o":
            args += ["-o", obj]
            skip = True
        elif (
            os.path.realpath(os.path.join(build_dir, arg)) == os.path.realpath(SOURCE)
            or arg == SOURCE
        ):
            args.append(src)
        else:
            args.append(arg)
    result = subprocess.run(args, cwd=build_dir, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr[-2000:]
    link = link_line.replace(OBJECT, shlex.quote(obj)).replace(
        f"-o {TARGET}", f"-o {shlex.quote(exe)}"
    )
    result = subprocess.run(link, cwd=build_dir, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr[-2000:]
    return exe, ""


def run_case(exe, case):
    result = subprocess.run(
        [sys.executable, TEST, "--binary", exe, "--case", case],
        capture_output=True,
        text=True,
        timeout=600,
    )
    return result.returncode, (result.stdout + result.stderr)[-1500:]


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--build-dir", required=True)
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--only", action="append")
    args = parser.parse_args()
    build_dir = os.path.abspath(args.build_dir)
    with open(SOURCE) as f:
        original = f.read()
    mutants = [m for m in MUTANTS if not args.only or m[0] in args.only]
    errors = []
    for mutant in mutants:
        name, old = mutant[0], mutant[2]
        if original.count(old) != occurrences(mutant):
            errors.append(
                f"{name}: mutation text found {original.count(old)} times, "
                f"expected {occurrences(mutant)}"
            )
    if errors:
        print("\n".join(errors))
        return 2
    compile_cmd, link_line = build_commands(build_dir)
    root = tempfile.mkdtemp(prefix="adnl-transport-mutants-")
    try:
        baseline, err = build(
            build_dir, compile_cmd, link_line, original, os.path.join(root, "baseline")
        )
        if baseline is None:
            print(f"baseline does not build:\n{err}")
            return 2
        cases = sorted({m[1] for m in mutants})
        for case in cases:
            code, output = run_case(baseline, case)
            if code != 0:
                print(f"GREEN CONTROL FAILED: case {case} fails on the unmutated source\n{output}")
                return 2
            print(f"green  {case}", flush=True)

        def one(mutant):
            name, case, old, new = mutant[:4]
            exe, err = build(
                build_dir,
                compile_cmd,
                link_line,
                original.replace(old, new),
                os.path.join(root, name),
            )
            if exe is None:
                return name, case, "build-error", err
            code, output = run_case(exe, case)
            return name, case, ("red" if code == 1 else f"exit-{code}"), output

        failed = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for name, case, verdict, detail in pool.map(one, mutants):
                print(f"{verdict:12} {name} -> {case}", flush=True)
                if verdict != "red":
                    failed.append(name)
                    print(detail)
        if failed:
            print(f"{len(failed)} mutants were not caught: {', '.join(failed)}")
            return 1
        print(f"all {len(mutants)} mutants caught")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
