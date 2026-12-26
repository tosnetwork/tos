#!/usr/bin/env python3
# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Checks the proofs in this directory. See README.md for what they claim.

  check.py theorems   build the Lean proofs, audit their axioms, compare the exported tables
  check.py bounded    check both quorum paths, send settlement, admission, storage, trials, publication,
                      cell construction, action completion, the receiving side, the prices, the rent
                      and the shielded pool contract
  check.py mutants    break each checked piece and require the check to fail; this runs both of
  check.py mutants-transaction   those of a transaction, the consensus rules and the theorems, and
  check.py mutants-state         those of a block, the queues between shards and how a state is written
  check.py copy       prove the cell bit copy and refute its mutations
  check.py data       verify ordinary cell payloads and no-hash serialization
  check.py            all five
  check.py statements print the theorems, for lean/statements.txt after a deliberate change

`lake` and `esbmc` are taken from PATH.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import func

FORMAL = Path(__file__).resolve().parent
ROOT = FORMAL.parent
BUILD = FORMAL / "build"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
STATEMENTS = FORMAL / "lean/statements.txt"
TABLES = ("decision-log", "quorum", "fees", "settlement", "attempts")
HARNESS = re.compile(r'^extern "C" void (\w+)\(\) \{', re.M)


def run(*command: str, cwd: Path = ROOT) -> tuple[int, str]:
    done = subprocess.run(
        command, cwd=cwd, text=True, capture_output=True, timeout=1800, check=False
    )
    return done.returncode, done.stdout + done.stderr


def fail(what: str, output: str = "") -> None:
    sys.exit(f"{output[-4000:]}\nFORMAL_CHECK_FAILED: {what}")


def statements(lean: Path) -> str:
    """Every audited theorem as Lean states it. The copy under version control keeps a claim from
    being dropped or weakened without a change that a reviewer sees."""
    names = re.findall(r"^#print axioms (\S+)$", (lean / "Axioms.lean").read_text(), re.M)
    source = "import Simplex\nimport Transfer\nset_option format.width 100\n"
    source += "".join(f"#check @{name}\n" for name in names)
    with tempfile.TemporaryDirectory() as scratch:
        file = Path(scratch) / "Statements.lean"
        file.write_text(source)
        code, output = run("lake", "env", "lean", str(file), cwd=lean)
    if code != 0:
        fail("every theorem has a statement", output)
    return output


def theorems(lean: Path = FORMAL / "lean") -> None:
    code, output = run("lake", "build", cwd=lean)
    if code != 0:
        fail("the Lean proofs build", output)
    # Only these lines: the modules built after them can fill the end of the output that is shown.
    unproved = [line for line in output.splitlines() if "declaration uses" in line]
    if unproved:
        fail("each theorem has a proof", "\n".join(unproved))

    claimed = (lean / "Axioms.lean").read_text().count("#print axioms ")
    code, output = run("lake", "env", "lean", "Axioms.lean", cwd=lean)
    if code != 0:
        fail("every claimed theorem exists", output)
    flat = " ".join(output.split())
    audited = re.findall(
        r"'[\w.]+' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])", flat
    )
    if claimed == 0 or len(audited) != claimed:
        fail(f"all {claimed} theorems are audited, got {len(audited)}", output)
    extra = {a for axioms in audited for a in axioms.split(", ") if a} - STANDARD_AXIOMS
    if extra:
        fail(f"no axiom beyond the standard ones: {sorted(extra)}", output)

    if statements(lean) != STATEMENTS.read_text():
        fail(f"{STATEMENTS.name} lists the theorems and what each one says")

    printed = [(table, FORMAL / "vectors" / f"{table}.txt") for table in TABLES]
    for name, file in (
        ("rules", "settlement"),
        ("receive", "receive"),
        ("rent", "rent"),
        ("returned", "returned"),
        ("kept", "kept"),
        ("block", "block"),
        ("queue", "queue"),
        ("encoding", "encoding"),
    ):
        printed += [(name + kind, FORMAL / "rules" / (file + kind)) for kind in (".h", ".rs")]
    # The pool is a contract: there is one source of it, which both nodes run.
    printed.append(("pool.h", FORMAL / "rules" / "pool.h"))
    for name, file in printed:
        code, output = run(str(lean / ".lake/build/bin/vectors"), name)
        if code != 0 or output != file.read_text():
            fail(f"{file.relative_to(FORMAL)} is what the proved definitions print")
    print(f"theorems: {claimed} proved, {len(TABLES)} tables and the printed rules current")


PATHS: tuple[tuple[str, ...], ...] = ((), ("-DTOS_QUORUM_FORCE_PORTABLE",))


@dataclass(frozen=True)
class Source:
    """A header of the node, the proofs over it and the ways to compile it."""

    proofs: str
    root: Path
    header: str
    paths: tuple[tuple[str, ...], ...]
    count: int

    def esbmc(self, harness: str, root: Path, *options: str) -> tuple[int, str]:
        return run(
            "esbmc", str(FORMAL / "esbmc" / self.proofs), "-I", str(FORMAL / "esbmc/include"), "-I", str(FORMAL), "-I", str(root),
            *options, *(() if "--bitwuzla" in options else (SOLVERS.get(harness, "--boolector"),)), "--function", harness, "--std", "c++20", "--timeout", "600",
            *(() if harness in WRAPS else ("--unsigned-overflow-check",)),
        )  # fmt: skip

    def harnesses(self) -> list[str]:
        found = HARNESS.findall((FORMAL / "esbmc" / self.proofs).read_text())
        if len(found) != self.count:
            fail(f"{self.count} proofs in {self.proofs}, found {len(found)}")
        return found


QUORUM = Source("quorum.cpp", ROOT, "tos/quorum.h", PATHS, 5)
SETTLEMENT = Source("settlement.cpp", ROOT / "crypto", "block/send-settlement.h", ((),), 11)
ADAPTER = Source("adapter.cpp", ROOT / "crypto", "block/send-adapter.h", ((),), 3)
# How the message ends, whether it is one to bounce, and whose order of the phases runs.
RECEIVING = [
    f"{ending}_{flag}_{order}"
    for ending in ("skipped", "failed", "fined", "returned", "outgrown", "succeeded")
    for flag in ("bounce", "plain")
    for order in ("collated", "checked")
]
# External messages, and special accounts with either kind of internal message.
RECEIVING += [
    f"{ending}_{kind}"
    for ending in ("skipped", "failed", "fined", "returned", "outgrown", "succeeded")
    for kind in ("external", "special_bounce", "special_plain")
]
# Pick the solver per obligation, including the mixed-width division.
SOLVERS: dict[str, str] = {
    "copy_bits": "--bitwuzla",
    "created_data": "--bitwuzla",
    "wire_data": "--bitwuzla",
    "allowance_is_the_rule": "--bitwuzla",
    "reading_ends_by_the_rule": "--bitwuzla",
    "finishing_is_the_rule": "--bitwuzla",
    # Sums and differences only, which are linear arithmetic of integers.
    **dict.fromkeys(RECEIVING, "--z3"),
    **dict.fromkeys(("masterchain", "basechain", "other_chain"), "--z3"),
    # Products of free integers, which it brings to one form.
    "any_time": "--z3",
    "every_period": "--z3",
}
# checked_add detects overflow by letting the sum wrap.
# store_field checks deliberate unsigned truncation by reconstructing the low bits.
# link_field retains unsigned overflow checking for the actual message tags.
# store_bits shifts away bits already written by the full-width store.
# copy_bits shifts already consumed words out of the unsigned accumulator.
WRAPS = (
    "nothing_wraps_unseen", "store_field", "store_bits", "copy_bits",
    # The last one of the number of a shard is found with its negation, which wraps.
    "a_label", "a_text", "shards", "one_record", "update", "reduced", "compacted", "some_record", "one_message",
    "after_split", "after_merge",
)  # fmt: skip


ENTRY_MUTANTS = (
    ("act_rec.mode);", "act_rec.mode & ~16U);"),
    ("info.value->size_refs() != 0", "info.value->size_refs() > 1"),
    ("*use_plain &&", "true &&"),
    ("!had_extra &&", "true &&"),
    ("info.ihr_disabled &&", "true &&"),
    ("!coins.unpack(info.value)", "(coins.unpack(info.value), false)"),
    ("schedule(cfg.fwd_mc)", "schedule(cfg.fwd_std)"),
    ("p.bit_price, p.cell_price", "p.cell_price, p.bit_price"),
    ("ap.fail_action_fine->sgn()", "0"),
    ("ap.tot_msg_cells ||", "false ||"),
    ("funding(ap.remaining_balance, coins)", "funding(coins, coins)"),
    ("l.max_total_msg_cells, l.max_total_msg_bits", "l.max_total_msg_bits, l.max_total_msg_cells"),
    (
        "dispatch(c, before, inputs.balance, inputs.value)",
        "dispatch(c, before, inputs.balance, inputs.balance)",
    ),
)


def entry(broken: bool) -> None:
    """Extract the production condition and the lambda body through dispatch."""
    folder = ROOT / "crypto/block"
    text = (folder / "transaction.cpp").read_text()
    if (folder / "transaction.h").read_text().count(
        "static constexpr unsigned max_allowed_merkle_depth = 2;"
    ) != 1:
        fail("review the entry depth projection")
    unpacked = "  if (!tlb::unpack_exact(cs, act_rec)) {\n    return -1;\n  }\n"
    mask = "  if ((act_rec.mode & 16) && cfg.bounce_on_fail_enabled)"
    raw = "  const bool had_extra = "
    normalize = "  if (!ext_msg && cfg.extra_currency_v2) {"
    start = "  // can still process the same validated message, including its layout.\n  if ("
    frame = """) {
    auto attempt = [&]() -> std::optional<int> {
      using namespace block::settlement;
#ifdef TOS_TEST_PLAIN_SEND
      if (plain_stop == 6 || plain_stop == redoing)
        return {};
#endif
"""
    stop = "      const auto budget = allowance(d.prices, d.request);"
    markers = (unpacked, mask, raw, normalize, start, frame, stop)
    if any(text.count(marker) != 1 for marker in markers):
        fail("unique single-send entry boundaries and release lambda")
    offsets = [text.index(marker) for marker in markers]
    if offsets != sorted(offsets):
        fail("capture mode before masking and raw extra currencies before normalization")
    capture = text.split(unpacked)[1].split(mask)[0]
    capture += raw + text.split(raw)[1].split(normalize)[0]
    guard, body = text.split(start)[1].split(stop)[0].split(frame)
    source = Source("entry.cpp", ROOT / "crypto", "block/transaction.cpp", ((),), 1)
    (harness,) = source.harnesses()
    with tempfile.TemporaryDirectory() as tmp:
        inputs = Path(tmp) / "entry-inputs.inc"
        condition = Path(tmp) / "entry-guard.inc"
        trial = Path(tmp) / "entry-body.inc"
        for old, new in ENTRY_MUTANTS if broken else (("", ""),):
            inputs.write_text(capture)
            condition.write_text(guard)
            trial.write_text(body)
            if broken:
                targets = [file for file in (inputs, condition, trial) if old in file.read_text()]
                if len(targets) != 1:
                    fail(f"ambiguous single-send control {old}")
                replace_once(targets[0], old, new)
            code, output = source.esbmc(harness, Path(tmp), "-I", str(source.root))
            if broken:
                if (
                    code == 0
                    or "VERIFICATION FAILED" not in output
                    or not re.search(
                        r"Violated property:\s+file [^\n]*entry\.cpp [^\n]*function entry\s+assertion result\.",
                        output,
                    )
                ):
                    fail(f"entry decision or fields must refute {new}", output)
                print(f"entry: refuted {old} -> {new}")
            elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail("production single-send entry", output)
    if not broken:
        print("bounded: 1 proof over the entry guard and field selection in block/transaction.cpp")


TRIAL_MUTANTS = {
    "layout": (
        ("if (redoing >= 1)", "if (redoing == 1)"),
        ("size_refs() >= 2", "size_refs() > 2"),
        ("fetch_ulong(2) == 2", "fetch_ulong(2) != 2"),
        ("store_long_bool(3, 2)", "store_long_bool(2, 2)"),
        ("redoing = 2;", "redoing = 1;"),
        ("redoing >= 2", "redoing >= 1"),
        ("size_ext() > 1", "size_ext() >= 1"),
        ("prefetch_ulong(1) == 0", "prefetch_ulong(1) == 1"),
        ("store_long_bool(1, 1)", "store_long_bool(1, 2)"),
        ("msg.body = vm::load_cell_slice_ref(cell);", ""),
        ("msg.init = vm::load_cell_slice_ref(cell);", ""),
        ("ERRCODE_FAIL_ACTION_PHASE = -666", "ERRCODE_FAIL_ACTION_PHASE = -1"),
        ("return (err);", "return 0;"),
    ),
    "reading": (
        ("stat(budget)", "stat(0)"),
        ("{msg.init, msg.body}", "{msg.body, msg.init}"),
        ("part, true, 3", "part, false, 3"),
        ("part, true, 3", "part, true, 1"),
        ("stat.cells <= budget", "stat.cells < budget"),
        ("return {};\n          break;", "return 0;\n          break;"),
        ("if (!end.fits)\n        return {};", "if (!end.fits)\n        return 0;"),
        ("std::max(depth,", "std::min(depth,"),
        ("counts(stat, depth)", "counts(stat, 0)"),
        ("budget, counts", "0, counts"),
        ("!end.fits", "false"),
    ),
    "trial": (
        ("auto header = info;", "auto header = trial.info;"),
        ("n >>= 8", "n >>= 7"),
        ("amount(end.net)", "amount(end.rest)"),
        ("amount(end.rest)", "amount(end.mine)"),
        ("rest.is_null()", "false"),
        ("!coins.pack_to(header.value)", "false"),
        ("!block::tlb::t_Tomis.pack_integer(header.fwd_fee, rest)", "false"),
        ("!tlb::csr_pack(trial.info, header)", "false"),
        ("redoing == 2", "redoing == 1"),
        ("return -2;", "return {};"),
        ("before, end, cb.size()", "before, end, 0"),
        ("packed = cb.finalize();", ""),
        ("!block::tlb::t_Message.validate_ref(packed)", "false"),
        ("!block::gen::t_Message_Any.validate_ref(packed)", "false"),
    ),
    "retry": (
        ("bool use_plain = true;", "bool use_plain = false;"),
        ("if (err_code == -2) {\n          err_code", "if (err_code == 37) {\n          err_code"),
        ("cfg, 1, &use_plain", "cfg, 2, &use_plain"),
        ("cfg, 2, &use_plain", "cfg, 1, &use_plain"),
        ("*use_plain = false;", "*use_plain = true;"),
        ("return *result;", "return 0;"),
    ),
}


def trials(broken: bool) -> None:
    """Join the entry and publication boundaries and extract the actual retry decisions."""
    text = (ROOT / "crypto/block/transaction.cpp").read_text()
    # Keep the trial body contiguous. A change between adjacent checks must be reviewed.
    action = "      case block::gen::OutAction::action_send_msg: {\n"
    reserve = "      }\n      case block::gen::OutAction::action_reserve_currency:"
    start = "      const auto budget = allowance(d.prices, d.request);"
    amount = "      auto amount = [](Amount n) -> td::RefInt256 {"
    stop = "#ifdef TOS_TEST_PLAIN_SEND\n      if (plain_stop == 5)\n        return {};\n#endif\n      Book after{};"
    closing = "    };\n    if (auto result = attempt())"
    original = "  }\n#endif\n  // fetch message pricing info"
    errors = "#define FAIL_UNLESS_ERRCODE_MSG(condition, err, msg)"
    end_errors = "#define FAIL_UNLESS_ERRCODE(condition, err)"
    failure = "static constexpr int ERRCODE_FAIL_ACTION_PHASE = -666;"
    layout = "  if (redoing >= 1) {"
    header = "  block::gen::CommonMsgInfoRelaxed::Record_int_msg_info info;\n  bool ext_msg = msg.info->prefetch_ulong(1);"
    markers = (
        errors,
        end_errors,
        failure,
        action,
        reserve,
        layout,
        header,
        start,
        amount,
        stop,
        closing,
        original,
    )
    if any(text.count(m) != 1 for m in markers):
        fail("unique trial and retry boundaries")
    offsets = [text.index(m) for m in markers]
    if offsets != sorted(offsets):
        fail("trial and retry order")
    first, last, code_at, a, b, left, right, c, d, e, f, g = offsets
    macros = text[first : text.index("\n\n", last) + 1]
    pieces = {
        "layout": {
            "layout_errors": macros + text[code_at : code_at + len(failure)] + "\n",
            "layout": text[left:right],
        },
        "reading": {"reading": text[c:d]},
        "trial": {"trial": text[d:e]},
        "retry": {"retry": text[a + len(action) : b], "fallback": text[f + len("    };\n") : g]},
    }
    for name, parts in pieces.items():
        source = Source(f"{name}.cpp", ROOT / "crypto", "block/transaction.cpp", ((),), 1)
        (harness,) = source.harnesses()
        if name != harness:
            fail(f"expected {name} harness")
        with tempfile.TemporaryDirectory() as tmp:
            for old, new in TRIAL_MUTANTS[name] if broken else (("", ""),):
                for file, fragment in parts.items():
                    (Path(tmp) / f"{file}.inc").write_text(fragment)
                if broken:
                    targets = [file for file, fragment in parts.items() if old in fragment]
                    if len(targets) != 1:
                        fail(f"ambiguous {name} mutation {old}")
                    replace_once(Path(tmp) / f"{targets[0]}.inc", old, new)
                code, output = source.esbmc(harness, Path(tmp), "-I", str(source.root))
                if broken:
                    if (
                        code == 0
                        or "VERIFICATION FAILED" not in output
                        or not re.search(
                            rf"Violated property:\s+file [^\n]*{name}\.cpp [^\n]*function (?:{name}|try_action_send_msg)\s+assertion ",
                            output,
                        )
                    ):
                        fail(f"{name} assertions must refute {old} -> {new}", output)
                    print(f"{name}: refuted {old!r} -> {new!r}")
                elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"production {name}", output)
    if not broken:
        print(
            "bounded: 4 proofs over layout, storage reading, trial packing and retries in block/transaction.cpp"
        )


# These controls must reach the precise link assertion through the production
# constructor and both no-VM forwarding calls.
BUILDER_BINDINGS = {
    ("bits(0)", "bits(1)"): "cb.bits == 0",
    ("refs_cnt(0)", "refs_cnt(1)"): "cb.refs_cnt == 0",
    (
        "return finalize_novm(special);",
        "return finalize_novm(true);",
    ): "!made[0].special && !made[1].special",
    (
        "finalize_novm_nothrow(special)",
        "finalize_novm_nothrow(true)",
    ): "!made[0].special && !made[1].special",
}

BUILDER_MUTANTS = {
    "append_slice": (
        ("new_bits <= Cell::max_bits - bits &&", "new_bits < Cell::max_bits - bits &&"),
        ("new_refs <= (unsigned)Cell::max_refs", "new_refs < (unsigned)Cell::max_refs"),
        ("bits += (unsigned)bit_count", "bits += 0"),
        ("td::BitPtr{data, pos}", "td::BitPtr{data, 0}"),
        ("cs.data_bits(), len", "cs.data_bits(), 0"),
        ("return bits_en - bits_st;", "return bits_en;"),
        ("return refs_en - refs_st;", "return refs_en;"),
        ("return bits_st;", "return 0;"),
        ("data(), (int)cur_pos()", "data(), 0"),
        ("ptr(_ptr), offs(_offs)", "ptr(_ptr), offs(0)"),
        (
            "to.ptr, to.offs, from.ptr, from.offs",
            "to.ptr, from.offs, from.ptr, to.offs",
        ),
        ("from.offs, bit_count);", "from.offs, 0);"),
        ("refs_st + offset", "offset"),
        ("if (offset < size_refs())", "if (offset + 1 < size_refs())"),
        ("tree_node.create_child(ref_id)", "tree_node.create_child(0)"),
        ("if (!tree_node.empty())", "if (tree_node.empty())"),
        ("cs.prefetch_ref(i)", "cs.prefetch_ref(0)"),
        ("refs[refs_cnt++] = cs", "refs[refs_cnt] = cs"),
        ("cs_ref.not_null() &&", "false &&"),
        ("cs_ref.not_null() &&", "!cs_ref.not_null() ||"),
    ),
    "store_field": (
        ("val_bits > 64", "val_bits >= 64"),
        ("return new_bits <=", "return new_bits <"),
        ("(unsigned long long)val <<", "(unsigned long long)0 <<"),
        ("data, pos, val, top_bits", "data, 0, val, top_bits"),
        ("refs_cnt < Cell::max_refs", "refs_cnt + 1 < Cell::max_refs"),
        ("&& ref.not_null()", "&& true"),
    ),
    "link_field": (
        *BUILDER_BINDINGS,
        ("cb.store_long_bool(3, 2)", "cb.store_long_bool(2, 2)"),
        ("cb.store_long_bool(1, 1)", "cb.store_long_bool(0, 1)"),
        ("bits = refs_cnt = 0", "refs_cnt = 0"),
        ("bits = refs_cnt = 0", "bits = 0"),
        ("size(), td::mutable_span", "0, td::mutable_span"),
        ("refs.data(), size_refs()", "refs.data(), 0"),
        ("res = finalize(special)", "res = finalize(true)"),
        ("return (res = finalize", "return !(res = finalize"),
    ),
}


def builder_parts() -> dict[str, str]:
    folder = ROOT / "crypto/vm/cells"
    body = (folder / "CellBuilder.cpp").read_text()
    header = (folder / "CellBuilder.h").read_text()
    traits = (folder / "CellTraits.h").read_text()
    for text, declaration in (
        (traits, "    max_refs = 4,\n    max_bytes = 128,\n    max_bits = 1023,"),
        (
            header,
            "  unsigned bits;\n  unsigned refs_cnt;\n  std::array<Ref<Cell>, Cell::max_refs> refs;\n  mutable unsigned char data[Cell::max_bytes];",
        ),
    ):
        if text.count(declaration) != 1:
            fail("review the builder representation and cell bounds")

    def extract(text: str, signature: str, indent: str = "") -> str:
        start = "\n" + indent + signature + " {\n"
        end = "\n" + indent + "}\n"
        if text.count(start) != 1:
            fail(f"expected one definition of {signature}")
        i = text.index(start)
        j = text.index(end, i + len(start))
        return text[i : j + len(end)]

    transaction = (ROOT / "crypto/block/transaction.cpp").read_text()
    chains = re.findall(
        r"FAIL_UNLESS_ERRCODE\((cb\.append_cellslice_bool\([^;]*?),\s*ERRCODE_FAIL_ACTION_PHASE\);",
        transaction,
    )
    if len(chains) != 2 or "msg.init" not in chains[0] or "msg.body" not in chains[1]:
        fail("expected the initializer and body builder expressions in that order")
    ptr = (ROOT / "crypto/common/bitstring.h").read_text()
    pointer_start = "template <class Pt>\nstruct BitPtrGen {"
    pointer_end = "  BitPtrGen& operator+=(int _offs) {"
    if ptr.count(pointer_start) != 1 or ptr.count(pointer_end) != 1:
        fail("review bit pointer constructors")
    pointers = ptr[ptr.index(pointer_start) : ptr.index(pointer_end)] + "};\n"
    for name in ("BitPtr", "ConstBitPtr"):
        typedef = re.findall(rf"^typedef BitPtrGen<[^>]+> {name};$", ptr, re.M)
        if len(typedef) != 1:
            fail(f"review {name} definition")
        pointers += typedef[0] + "\n"
    slice_header = (folder / "CellSlice.h").read_text()
    if slice_header.count("  unsigned bits_st, refs_st;\n  unsigned bits_en, refs_en;") != 1:
        fail("review the slice endpoints")
    return {
        "pointers": pointers,
        "bridge": extract(
            (ROOT / "crypto/common/bitstring.cpp").read_text(),
            "void bits_memcpy(BitPtr to, ConstBitPtr from, std::size_t bit_count)",
        ),
        "slice_header": "".join(
            extract(slice_header, sig, "  ")
            for sig in (
                "unsigned size() const",
                "unsigned size_refs() const",
                "unsigned cur_pos() const",
                "const unsigned char* data() const",
                "td::ConstBitPtr data_bits() const",
            )
        ),
        "prefetch": extract(
            (folder / "CellSlice.cpp").read_text(),
            "Ref<Cell> CellSlice::prefetch_ref(unsigned offset) const",
        ),
        "link_init": chains[0] + "\n",
        "link_body": chains[1] + "\n",
        "builder_header": "".join(
            extract(header, sig, "  ")
            for sig in (
                "unsigned size_refs() const",
                "unsigned size() const",
                "bool finalize_to(Ref<Cell>& res, bool special = false)",
            )
        ),
        "builder": function("crypto/vm/cells/CellBuilder.cpp", "CellBuilder::CellBuilder()")
        + "".join(
            extract(body, sig)
            for sig in (
                "bool CellBuilder::can_extend_by(std::size_t new_bits, unsigned new_refs) const",
                "bool CellBuilder::can_extend_by(std::size_t new_bits) const",
                "inline bool CellBuilder::prepare_reserve(std::size_t bit_count)",
                "bool CellBuilder::store_long_bool(long long val, unsigned val_bits)",
                "CellBuilder& CellBuilder::store_long(long long val, unsigned val_bits)",
                "CellBuilder& CellBuilder::store_long_top(unsigned long long val, unsigned top_bits)",
                "bool CellBuilder::store_ref_bool(Ref<Cell> ref)",
                "bool CellBuilder::append_cellslice_bool(const CellSlice& cs)",
                "bool CellBuilder::append_cellslice_bool(Ref<CellSlice> cs_ref)",
                "td::Result<Ref<DataCell>> CellBuilder::finalize_novm_nothrow(bool special)",
                "Ref<DataCell> CellBuilder::finalize_novm(bool special)",
                "Ref<DataCell> CellBuilder::finalize(bool special)",
            )
        ),
    }


WORD_MUTANTS = {
    "store_bits": (
        ("to_offs >> 3", "to_offs >> 4"),
        ("to_offs &= 7", "to_offs &= 3"),
        ("td::bswap64(val)", "val"),
        ("top_bits >> 3", "top_bits >> 4"),
        ("-0x100 >> to_offs", "0"),
        ("val >> to_offs", "val >> (to_offs + 1)"),
        ("td::bswap64(z)", "z"),
        ("8 - to_offs", "9 - to_offs"),
        ("to[8] & mask", "to[8] & 0"),
        ("td::bswap32((unsigned)(z >> 32))", "(unsigned)(z >> 32)"),
        ("char)(z >> p);", "char)(z >> (p + 1));"),
        ("*to & mask", "*to & 0"),
        ("(z >> p) & ~mask", "(z >> p) & 0"),
    ),
}


def word_parts() -> dict[str, str]:
    bits = (ROOT / "crypto/common/bitstring.cpp").read_text()
    types = (ROOT / "tdutils/td/utils/int_types.h").read_text()
    helpers = (ROOT / "tdutils/td/utils/bits.h").read_text()
    start = "void bits_store_long_top(unsigned char* to, int to_offs, unsigned long long val, unsigned top_bits) {"
    stop = "void bits_store_long_top(BitPtr to, unsigned long long val, unsigned top_bits) {"
    if bits.count(start) != 1 or bits.count(stop) != 1 or bits.index(start) >= bits.index(stop):
        fail("review the word writer and overload boundary")
    # Select the builtins used by the little-endian Linux build.
    aliases = ""
    swap = ""
    for width in (32, 64):
        name = f"uint{width}"
        alias = f"using {name} = std::{name}_t;"
        function = (
            f"inline {name} bswap{width}({name} x) {{\n  return __builtin_bswap{width}(x);\n}}"
        )
        if types.count(alias) != 1 or helpers.count(function) != 1:
            fail(f"review the {width}-bit type and byte swap")
        aliases += alias + "\n"
        swap += function + "\n"
    return {"word": bits[bits.index(start) : bits.index(stop)], "swap": aliases + swap}


def word(broken: bool) -> None:
    source = Source("word.cpp", ROOT / "tdutils", "bitstring.cpp", ((),), 1)
    check_extracted(source, word_parts(), WORD_MUTANTS, 129, broken)
    if not broken:
        print("bounded: 1 proof over the full-cell bit writer in common/bitstring.cpp")


COPY_MUTANTS = (
    (-2, "from_offs >> 3", "from_offs >> 4"),
    (-2, "to_offs >> 3", "to_offs >> 4"),
    (-2, "from_offs &= 7", "from_offs &= 3"),
    (-2, "to_offs &= 7", "to_offs &= 3"),
    (-2, "std::memcpy(to, from, l);", "std::memcpy(to, from, l - 1);"),
    (-2, "std::memcpy(to + 1, from + 1, l - 1);", "std::memcpy(to + 1, from, l - 1);"),
    (-2, "to[l] & ~mask", "to[l] & 0"),
    (-1, "acc <<= sz", "acc <<= (sz + 1)"),
    (-1, "*to & (0xff >> b)", "*to & 0"),
    (0, "acc |= (*from++ & (0xff >> from_offs))", "acc |= *from++"),
    (0, "acc |= *from++;", "acc |= 0 * *from++;"),
    (0, "acc |= (*from >> (8 - bit_count))", "acc |= 0"),
    (0, "*to++ = (unsigned char)(acc >> b)", "*to++ = (unsigned char)(acc >> (b + 1))"),
    (1, "td::bswap32(as<unsigned>(from))", "as<unsigned>(from)"),
    (1, "td::bswap32((unsigned)(acc >> b))", "(unsigned)(acc >> b)"),
    (1, "to += 4;", "to += 3;"),
    (2, "from += 4;", "from += 3;"),
    (2, "acc <<= 32;", "acc <<= 31;"),
)


def copy_groups() -> list[int]:
    """Check coverage of every legal residue and length."""
    cell = (ROOT / "crypto/vm/cells/DataCell.cpp").read_text()
    layout = (
        "auto cell_size = sizeof(DataCell) + level_info_size + (bit_length + 7) / 8;",
        "auto mutable_data = cell.trailer_ + level_info_size;",
        "std::memcpy(mutable_data, data.data(), (bit_length + 7) / 8);",
    )
    if any(cell.count(line) != 1 for line in layout):
        fail("review the data cell payload size and source-end checks")
    groups = set()
    for src in range(8):
        for dst in range(8):
            for length in range(1024 - max(src, dst)):
                if src == dst:
                    groups.add(-2)
                elif src + length < 8:
                    groups.add(-1)
                else:
                    words, tail = divmod(src + length - 8, 32)
                    if length != 8 - src + 32 * words + tail:
                        fail("copy length decomposition")
                    groups.add(words)
    if groups != set(range(-2, 32)):
        fail("copy partition coverage")
    return sorted(groups)


SOURCE_END_MUTANTS = (
    (-2, "std::memcpy(to, from, l);", "std::memcpy(to, from + 1, l);"),
    (-1, "*from & (0xff >> from_offs)", "from[1] & (0xff >> from_offs)"),
    (0, "*from >> (8 - bit_count)", "from[1] >> (8 - bit_count)"),
    (1, "as<unsigned>(from)", "as<unsigned>(from + 1)"),
    (31, "from += 4;", "from += 5;"),
)


def copy_case(group: int, old: str = "", new: str = "", *, source_end: bool = False) -> None:
    source = Source("copy.cpp", ROOT / "tdutils", "bitstring.cpp", ((),), 1)
    if source.harnesses() != ["copy_bits"]:
        fail("review the bit copy harness")
    bits = (ROOT / "crypto/common/bitstring.cpp").read_text()
    start = "void bits_memcpy(unsigned char* to, int to_offs, const unsigned char* from, int from_offs, std::size_t bit_count) {"
    stop = "void bits_memcpy(BitPtr to, ConstBitPtr from, std::size_t bit_count) {"
    if bits.count(start) != 1 or bits.count(stop) != 1 or bits.index(start) >= bits.index(stop):
        fail("review the bit copy overload boundary")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "copy.inc"
        path.write_text(bits[bits.index(start) : bits.index(stop)])
        (Path(tmp) / "swap.inc").write_text(word_parts()["swap"])
        if old:
            replace_once(path, old, new)
        code, output = source.esbmc(
            "copy_bits",
            Path(tmp),
            "-I",
            str(source.root),
            "--unwind",
            "129",
            f"-DCOPY_GROUP={group}",
            *(("-DCHECK_SOURCE_END",) if source_end else ()),
        )
    label = "source end" if source_end else "copy"
    assertion = (
        "assertion bytes <= 128" if source_end else "assertion result == (inside ? input : before)"
    )
    if old:
        if source_end and group in (1, 31):
            # The word load reports the inner memcpy and its immediate caller in ConstAs.
            expected = (
                r"Violated property:\s+file /esbmc-vfs/libc/library/string\.c [^\n]*function __memcpy_impl\s+"
                r"called from file [^\n]*/td/utils/as\.h [^\n]*function operator unsigned int\s+"
                r"dereference failure: array bounds violated"
            )
        elif source_end:
            expected = (
                r"Violated property:\s+file (?:[^\n]*\n\s*called from file )?"
                r"[^\n]*copy\.inc [^\n]*function bits_memcpy\s+"
                r"dereference failure: (?:array bounds violated|memcpy length exceeds object bounds)"
            )
        else:
            expected = (
                r"Violated property:\s+file [^\n]*copy\.cpp [^\n]*function copy_bits\s+"
                + re.escape(assertion)
            )
        if code == 0 or "VERIFICATION FAILED" not in output or not re.search(expected, output):
            fail(f"unexpected result for {label} group {group} mutation {old} -> {new}", output)
        print(f"{label} group {group}: refuted {old!r} -> {new!r}", flush=True)
    elif (
        code != 0
        or "VERIFICATION SUCCESSFUL" not in output
        or "VERIFICATION FAILED" in output
        or assertion not in output
    ):
        fail(f"production {label} group {group}", output)
    else:
        print(f"{label} group {group}: passed", flush=True)


def copies() -> None:
    groups = copy_groups()
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(copy_case, groups))
        results = [pool.submit(copy_case, *args) for args in COPY_MUTANTS]
        for result in results:
            result.result()
        bounds = [pool.submit(copy_case, group, source_end=True) for group in groups]
        bounds.extend(pool.submit(copy_case, *args, source_end=True) for args in SOURCE_END_MUTANTS)
        for result in bounds:
            result.result()
    print(
        f"copy: {len(groups)} content and source-end groups proved, {len(results) + len(SOURCE_END_MUTANTS)} edits refused"
    )


def check_extracted(
    source: Source,
    parts: dict[str, str],
    mutations: dict[str, tuple[tuple[str, str], ...]],
    unwind: int,
    broken: bool,
) -> None:
    if source.harnesses() != list(mutations):
        fail(f"review the control inventory in {source.proofs}")
    with tempfile.TemporaryDirectory() as tmp:
        for harness, edits in mutations.items():
            for old, new in edits if broken else (("", ""),):
                for file, fragment in parts.items():
                    (Path(tmp) / f"{file}.inc").write_text(fragment)
                if broken:
                    targets = [file for file, fragment in parts.items() if old in fragment]
                    if len(targets) != 1:
                        fail(f"ambiguous {harness} mutation {old}")
                    replace_once(Path(tmp) / f"{targets[0]}.inc", old, new)
                code, output = source.esbmc(
                    harness, Path(tmp), "-I", str(source.root), "--unwind", str(unwind)
                )
                if broken:
                    expected = BUILDER_BINDINGS.get((old, new))
                    if expected and not refuted(code, output, source, (harness, expected)):
                        fail(f"{harness} must refute {old} -> {new} at {expected}", output)
                    if (
                        code == 0
                        or "VERIFICATION FAILED" not in output
                        or not re.search(
                            rf"Violated property:\s+file [^\n]*{re.escape(source.proofs)} [^\n]*function {harness}\s+assertion ",
                            output,
                        )
                    ):
                        fail(f"{harness} assertions must refute {old} -> {new}", output)
                    print(f"{harness}: refuted {old!r} -> {new!r}")
                elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"production {harness}", output)


def builder(broken: bool) -> None:
    source = Source("builder.cpp", ROOT, "CellBuilder.cpp", ((),), 3)
    check_extracted(source, builder_parts(), BUILDER_MUTANTS, 5, broken)
    if not broken:
        print("bounded: 3 proofs over CellBuilder slice, store and link operations")


def data_parts() -> dict[str, str]:
    folder = ROOT / "crypto/vm/cells"
    h = (folder / "DataCell.h").read_text()
    c = (folder / "DataCell.cpp").read_text()
    m = (folder / "LevelMask.h").read_text()
    traits = (folder / "CellTraits.h").read_text()
    for pin in ["Ordinary = 0,", "max_level = 3,", "hash_bytes = 32,", "depth_bytes = 2,"]:
        if traits.count(pin) != 1:
            fail("review ordinary cell traits")

    def section(text: str, start: str, end: str) -> str:
        if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
            fail(f"review cell layout between {start} and {end}")
        return text[text.index(start) : text.index(end)]

    def method(start: str) -> str:
        if h.count(start) != 1:
            fail(f"review data accessor {start}")
        i = h.index(start)
        return h[i : h.index("\n  }", i) + 4] + "\n"

    accessors = "".join(
        method(key)
        for key in [
            "LevelMask get_level_mask() const override {",
            "unsigned get_refs_cnt() const {",
            "unsigned get_bits() const {",
            "const unsigned char* get_data() const {",
            "Ref<Cell> get_ref(unsigned idx) const {",
            "bool is_special() const {",
            "int get_serialized_size(bool with_hashes = false) const {",
            "td::uint8 construct_d1(td::uint32 level) const {",
            "td::uint8 construct_d2() const {",
        ]
    ).replace(" const override {", " const {")
    wire = section(
        c, "int DataCell::serialize(unsigned char* buff,", "std::string DataCell::serialize()"
    )
    # Exclude the optional stored hashes and assert that this branch is unreachable.
    hashed = section(wire, "  if (with_hashes) {", "  std::memcpy(buff + 2, get_data(), len - 2);")
    return {
        "serialize": wire.replace(hashed, "  assert(!with_hashes);\n"),
        "accessors": accessors,
        "fields": section(
            h, "  unsigned bit_length_ : 11;", "  std::array<Ref<Cell>, max_refs> refs_{};"
        ),
        "construct": section(c, "DataCell::DataCell(int bit_length,", "\n}  // namespace vm"),
        "info": section(h, "struct LevelInfo {", "}  // namespace detail"),
        "mask": section(m, "class LevelMask {", "  LevelMask apply_or(")
        + " private:\n  td::uint32 mask_;\n};\n",
        "offset": section(c, "  auto level_info_size =", "  auto cell_size = sizeof(DataCell)"),
        "payload": section(
            c, "  auto mutable_data = cell.trailer_", "  auto level_info = new (cell.trailer_)"
        ),
        "refs": section(
            c, "  for (int i = 0; i < cell.refs_cnt_; ++i)", "  return Ref{allocated_cell,"
        ),
    }


DATA_MUTANTS = {
    "created_data": (
        ("bit_length_(bit_length)", "bit_length_(0)"),
        ("refs_cnt_(static_cast<td::uint8>(refs_cnt))", "refs_cnt_(0)"),
        ("level_(static_cast<td::uint8>(level_mask.get_level()))", "level_(0)"),
        ("level_mask_(level_mask.get_mask())", "level_mask_(0)"),
        ("checker.level_mask().get_level() + 1", "checker.level_mask().get_level() + 0"),
        ("cell.trailer_ + level_info_size", "cell.trailer_ + level_info_size - 1"),
        ("data.data(), (bit_length + 7) / 8", "data.data(), bit_length / 8"),
        ("last_byte |= 1;", "last_byte |= 0;"),
        ("last_byte >>= (7 - bit_length % 8);", "last_byte >>= (8 - bit_length % 8);"),
        ("cell.refs_[i] = refs[i];", "cell.refs_[i] = refs[0];"),
        ("return refs_[idx];", "return refs_[0];"),
        ("if (idx >= refs_cnt_)", "if (idx != 0 || idx >= refs_cnt_)"),
    ),
    "wire_data": (
        ("if (len > buff_size)", "if (len >= buff_size)"),
        ("return 0;", "return 1;"),
        ("get_bits() + 23", "get_bits() + 22"),
        ("construct_d1(max_level)", "construct_d1(0)"),
        ("get_mask() << 5", "get_mask() << 4"),
        ("buff[1] = construct_d2();", "buff[1] = 0;"),
        ("bit_length_ / 8 + (bit_length_ + 7) / 8", "bit_length_ / 8 * 2"),
        ("buff + 2, get_data()", "buff + 1, get_data()"),
        ("return len + hs;", "return len - 1;"),
    ),
}


def cell_data() -> None:
    source = Source("data.cpp", ROOT, "DataCell.cpp", ((),), 2)
    parts = data_parts()
    assertions = {"created_data": 8, "wire_data": 5}
    if source.harnesses() != list(assertions) or list(DATA_MUTANTS) != list(assertions):
        fail("review data cell proof coverage")
    with tempfile.TemporaryDirectory() as tmp:
        for name, fragment in parts.items():
            (Path(tmp) / f"{name}.inc").write_text(fragment)
        for harness, count in assertions.items():
            code, output = source.esbmc(
                harness, Path(tmp), "--array-flattener", "--scalarize-structs", "--unwind", "131"
            )
            checked = re.findall(
                rf"PASSED +\[{harness}\.assertion\.\d+\] +line +\d+ +assertion ", output
            )
            if (
                code
                or "VERIFICATION SUCCESSFUL" not in output
                or "VERIFICATION FAILED" in output
                or len(checked) != count
            ):
                fail(f"production {harness}", output)
            print(f"data: {harness} passed {count} assertions", flush=True)
    # Use native solver arrays to locate counterexamples without expanding all bytes.
    check_extracted(source, parts, DATA_MUTANTS, 131, True)
    print(f"data: {sum(map(len, DATA_MUTANTS.values()))} edits refused")


PUBLICATION_MUTANTS = (
    ("if (!finish(before,", "if (!end.packed || !finish(before,"),
    ("std::move(reserve)", "std::move(fines)"),
    ("std::move(collected)", "std::move(forwarding)"),
    ("after.bits", "after.cells"),
    ("++ap.end_lt;", "ap.end_lt += 0;"),
    ("std::move(packed)", "0u"),
    ("Code::skipped ? 0", "Code::skipped ? 1"),
    ("reserve.is_null()", "false"),
)


def publication_tail(text: str) -> str:
    """Share identical release code between the isolated and composed checks."""
    start = "      if (plain_stop == 5)\n        return {};\n#endif\n"
    stop = "    };\n    if (auto result = attempt())"
    if text.count(start) != 1 or text.count(stop) != 1 or text.index(start) >= text.index(stop):
        fail("unique publication boundaries")
    return text.split(start)[1].split(stop)[0]


def publication(broken: bool) -> None:
    tail = publication_tail((ROOT / "crypto/block/transaction.cpp").read_text())
    source = Source("publication.cpp", ROOT / "crypto", "block/transaction.cpp", ((),), 1)
    (harness,) = source.harnesses()
    with tempfile.TemporaryDirectory() as tmp:
        include = Path(tmp) / "publication.inc"
        for old, new in PUBLICATION_MUTANTS if broken else (("", ""),):
            include.write_text(tail)
            if broken:
                replace_once(include, old, new)
            code, output = source.esbmc(harness, Path(tmp), "-I", str(source.root))
            if broken:
                if "VERIFICATION FAILED" not in output:
                    fail(f"publication refutes {new}", output)
            elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail("production publication", output)
    if not broken:
        print("bounded: 1 proof over the publication tail in block/transaction.cpp")


CONNECTED_MUTANTS = (
    ("std::move(remaining)", "std::move(fines)"),
    ("std::move(collected)", "std::move(forwarding)"),
    ("std::move(reserve)", "std::move(fines)"),
    ("std::move(fines)", "std::move(reserve)"),
    ("after.skipped", "0"),
    ("++ap.end_lt;", "ap.end_lt += 0;"),
    ("std::move(packed)", "0u"),
    ("Code::skipped ? 0", "Code::skipped ? 37"),
    ("if (!finish(before,", "if (!end.packed || !finish(before,"),
)


COMPLETION_MUTANTS = (
    ("ap.result_code = 0;", ""),
    ("ap.no_funds = true;", "ap.no_funds = false;"),
    ("ap.total_action_fees += ap.action_fine;", "ap.total_action_fees += 0;"),
    ("end_lt = ap.end_lt = start_lt + 1;", "end_lt = ap.end_lt = start_lt;"),
    ("out_msgs = std::move(ap.out_msgs);", "out_msgs = Messages{};"),
    ("balance = ap.remaining_balance;", "balance = ap.reserved_balance;"),
)


def completion(broken: bool) -> None:
    text = (ROOT / "crypto/block/transaction.cpp").read_text()

    def region(start: str, stop: str) -> str:
        if text.count(start) != 1 or text.count(stop) != 1 or text.index(start) >= text.index(stop):
            fail("unique completion boundaries")
        return text[text.index(start) : text.index(stop)]

    cap = region("td::RefInt256 cap_failed_action_fine(", "bool reject_deploy_with_libraries(")
    tail = "bool complete(int err_code) { {\n" + region(
        "    if (err_code == -666)", "/**\n * Tries to set the code for an account."
    )
    source = Source("completion.cpp", ROOT / "crypto", "block/transaction.cpp", ((),), 2)
    harness, connected = source.harnesses()
    if (harness, connected) != ("completion", "published_completion"):
        fail("expected both action completion proofs")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "cap.inc").write_text(cap)
        published = Path(tmp) / "publication.inc"
        published.write_text(publication_tail(text))
        include = Path(tmp) / "completion.inc"
        for old, new in COMPLETION_MUTANTS if broken else (("", ""),):
            include.write_text(tail)
            if broken:
                replace_once(include, old, new)
            code, output = source.esbmc(harness, Path(tmp), "-I", str(source.root))
            if broken:
                if "VERIFICATION FAILED" not in output:
                    fail(f"completion refutes {new}", output)
            elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail("action completion", output)
        for old, new in CONNECTED_MUTANTS if broken else (("", ""),):
            include.write_text(tail)
            published.write_text(publication_tail(text))
            if broken:
                replace_once(published, old, new)
            code, output = source.esbmc(connected, Path(tmp), "-I", str(source.root))
            if broken:
                if (
                    code == 0
                    or "VERIFICATION FAILED" not in output
                    or not re.search(
                        r"Violated property:\s+file [^\n]*completion\.cpp [^\n]*function published_completion\s+assertion ",
                        output,
                    )
                ):
                    fail(f"composed completion must refute {old} -> {new}", output)
                print(f"composed: refuted {old!r} -> {new!r}")
            elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail("publication through action completion", output)
    if not broken:
        print(
            "bounded: 2 proofs over isolated and composed action completion in block/transaction.cpp"
        )


# In integers an unsigned number that is cut to fewer bits stays what it was. These run
# each part of the text with its real widths as well, which is slower.
BIT_PRECISE = [
    (name, "--bitwuzla")
    for name in ("skipped_bounce_collated", "failed_bounce_collated", "failed_plain_collated", "fined_plain_collated",
                 "succeeded_bounce_collated", "outgrown_plain_collated", "failed_external")
]  # fmt: skip
# Pin a complete property, even when one edit breaks several rules.
RENT_PAID = ("follows", "amount(t.storage_phase->fees_collected) == paid")
VALUE_SEEN = (
    "follows",
    "amount(t.value_seen.tomis) == (bounce ? amount(value) : receive_rules::lesser(amount(value), funds))",
)
RENT_DUE = ("follows", "amount(t.storage_phase->fees_due) == owed && amount(t.due_payment) == owes")
FUNDS = ("follows", "amount(t.funds.tomis) == funds")
SENT = (
    "follows",
    "t.sent == goes_back && (!goes_back || amount(t.returned.tomis) == receive_rules::left(back, t.in.price))",
)
FEES = ("follows", "amount(t.total_fees.tomis) == fees")
FINE = ("follows", "outcome < fined || amount(t.action_phase->action_fine) == fined_for")
BOOKED = ("follows", "outcome < fined || amount(t.action_phase->total_action_fees) == booked")
LEFT = ("follows", "amount(t.balance.tomis) == left")
LATER = ("follows", "t.end_lt == t.in.end_lt")
ONE_LATER = ("follows", "t.end_lt == t.start_lt + 1 && t.action_phase->end_lt == t.start_lt + 1")
CODE = ("follows", "t.new_code.id == (t.in.new_code ? t.in.new_code : old_code)")
DATA = ("follows", "t.new_data.id == t.compute_phase->new_data.id")
RESULT = ("follows", "t.action_phase->result_code == 0 && t.action_phase->result_arg == 0")
GONE = (
    "follows",
    "t.acc_status == (t.in.extras_left.not_null() ? Account::acc_uninit : Account::acc_deleted)",
)
FWD_FEE = ("follows", "t.bounce_phase->fwd_fees == receive_rules::left(t.in.price, t.in.first)")
FWD_INPUT = ("compute_fwd_fees", "cells == in.cells && bits == in.bits")
STATUS = (
    "follows",
    "t.acc_status == (deletes ? Account::acc_deleted : freezes ? Account::acc_frozen : status)",
)
MARKED = ("follows", "t.was_frozen == freezes && t.was_deleted == (deletes || gone)")
PAYS = ("follows", "pays == (amount(balance) >= import)")
TAKEN_IN = ("follows", "(collate ? order.collate() : order.validate()) == taken_in")
KNOWN = ("value", "there && n > -kBound && n < kBound")
CREDITED = ("follows", "static_cast<bool>(t.credit_phase) == !external")
SUCCESS = ("follows", "outcome < fined || t.action_phase->success == (outcome == succeeded)")
PUT_BACK = (
    "follows",
    "outcome == succeeded || (t.new_data.id == old_data && t.new_code.id == old_code)",
)
LIBRARIES = (
    "follows",
    "t.new_library.id == (acted && !above ? t.changed_library.id : old_library)",
)
LAST_PAID = (
    "follows",
    "t.last_paid == (special ? 0 : now) && t.storage_phase->last_paid_updated == t.last_paid",
)
CREDIT = ("follows", "external || amount(t.credit_phase->credit.tomis) == amount(value)")
BOUNCE = ("follows", "static_cast<bool>(t.bounce_phase) == returned")
BACK = ("follows", "t.returned.extra == (goes_back ? came : Extra{})")
PRICE = ("message_price", "p.compute_fwd_fees(cells, bits) == rule")
FIRST = ("first_part", "p.get_first_part(fee) == receive_rules::first(p.first_frac, fee)")
GAS_PRICE = (
    "gas_price",
    "cfg.compute_gas_price(used).n == receive_rules::gas_fee(cfg.flat_gas_limit, cfg.flat_gas_price, price, used)",
)

# Fragment, edit, harness, required property and optional solver arguments.
RECEIVING_MUTANTS = (
    ("storage", "compute_storage_fees(now, *(cfg.pricing)) + due_payment", "compute_storage_fees(now, *(cfg.pricing))",
     "skipped_bounce_collated", RENT_DUE),
    ("storage", "total_fees += res->fees_collected;", "total_fees += res->fees_collected;\n  res->fees_collected = td::zero_refint();",
     "skipped_bounce_collated", RENT_PAID),
    ("storage", "msg_balance_remaining.tomis = balance.tomis;", "", "failed_plain_collated", VALUE_SEEN),
    ("storage", "due_payment = total_due;", "", "skipped_bounce_collated", RENT_DUE),
    ("credit", "balance += msg_balance_remaining;", "", "skipped_bounce_collated", FUNDS),
    ("fine", "msg_balance_remaining = msg_balance_remaining_before_actions;", "", "returned_bounce_collated", SENT),
    ("fine", "total_fees += ap.action_fine;", "", "fined_plain_collated", FEES),
    ("cap", "action_fine + fail_action_fine, balance", "action_fine, balance", "fined_plain_collated", FINE),
    ("bounce", "msg_balance.tomis -= compute_phase->gas_fees;", "", "failed_bounce_collated", SENT),
    ("bounce", "msg_balance.tomis -= action_phase->action_fine;", "", "returned_bounce_collated", SENT),
    ("bounce", "bp.fwd_fees -= bp.fwd_fees_collected;", "", "skipped_bounce_collated", FWD_FEE),
    ("bounce", "td::make_refint(bp.fwd_fees)", "td::make_refint((unsigned)bp.fwd_fees)", "skipped_bounce_collated", SENT,
     "--bitwuzla"),
    ("bounce", "sstat.cells, sstat.bits", "sstat.bits, sstat.cells", "skipped_bounce_collated", FWD_INPUT),
    ("fine", "ap.total_action_fees = ap.action_fine;", "ap.total_action_fees = td::zero_refint();",
     "fined_plain_collated", BOOKED),
    ("storage", "total_due > cfg.freeze_due_limit", "total_due > td::zero_refint()", "failed_bounce_collated", STATUS),
    ("storage", "total_due > cfg.freeze_due_limit", "total_due > cfg.delete_due_limit", "skipped_plain_collated", STATUS),
    ("storage", "total_due > cfg.delete_due_limit && balance.extra.is_null()", "total_due > cfg.delete_due_limit",
     "failed_bounce_checked", STATUS),
    ("storage", "        case Account::acc_frozen:\n", "", "returned_plain_collated", STATUS),
    ("storage", "cfg.global_version >= 13", "cfg.global_version >= 18", "skipped_bounce_checked", MARKED),
    ("storage", "res->fees_collected = to_pay;\n    res->fees_due = td::zero_refint();\n    balance -= std::move(to_pay);",
     "res->fees_due = td::zero_refint();\n    balance -= std::move(to_pay);\n    res->fees_collected = to_pay;",
     "skipped_bounce_collated", FEES),
    ("default", "false", "true", "failed_bounce_collated", CREDIT),
    ("default", "false", "true", "failed_bounce_checked", CREDIT),
    ("collate", "*storage_phase_cfg, true, true", "*storage_phase_cfg, true, false", "failed_plain_collated", VALUE_SEEN),
    ("validate", "|| trs->action_phase->bounce", "", "returned_bounce_checked", BOUNCE),
    ("validate", "true, need_credit_phase", "true, false", "failed_plain_checked", VALUE_SEEN),
    ("done", "ap.total_action_fees += ap.action_fine;", "", "succeeded_bounce_collated", BOOKED),
    ("done", "ap.remaining_balance += ap.reserved_balance;", "", "succeeded_plain_collated", LEFT),
    ("done", "balance = ap.remaining_balance;", "", "succeeded_bounce_checked", LEFT),
    ("done", "ap.total_action_fees;  // NB", "ap.action_fine;  // NB", "succeeded_plain_checked", FEES),
    ("done", "(ap.remaining_balance.is_zero() ? Account::acc_deleted : Account::acc_uninit)", "Account::acc_deleted",
     "succeeded_bounce_collated", GONE),
    ("done", "was_deleted = true;", "", "succeeded_plain_collated", MARKED),
    ("done", "msg_balance_remaining = msg_balance_remaining_before_actions;", "", "outgrown_bounce_collated", SENT),
    ("done", "balance.tomis -= ap.action_fine;", "", "outgrown_plain_checked", LEFT),
    ("done", "ap.action_fine, ap.fail_action_fine", "ap.action_fine, td::zero_refint()", "outgrown_bounce_checked", FINE),
    ("done", "end_lt = ap.end_lt;", "", "succeeded_plain_collated", LATER),
    ("done", "end_lt = ap.end_lt = start_lt + 1;", "", "outgrown_plain_collated", ONE_LATER),
    ("done", "end_lt = ap.end_lt = start_lt + 1;", "end_lt = ap.end_lt = (unsigned short)(start_lt + 1);",
     "outgrown_plain_collated", ONE_LATER, "--bitwuzla"),
    ("done", "new_code = ap.new_code;", "", "succeeded_bounce_checked", CODE),
    ("done", "new_data = compute_phase->new_data;", "", "succeeded_plain_checked", DATA),
    ("done", "ap.result_arg = 0;", "", "succeeded_bounce_collated", RESULT),
    ("done", "ap.result_code = 0;", "", "succeeded_plain_checked", RESULT),
    ("collate", "trans->action_phase->state_exceeds_limits || ", "", "outgrown_bounce_collated", BOUNCE),
    ("validate", "trs->action_phase->state_exceeds_limits || ", "", "outgrown_bounce_checked", BOUNCE),
    ("import", "balance.tomis < in_fwd_fee", "balance.tomis <= in_fwd_fee", "failed_external", PAYS),
    ("import", "balance -= in_fwd_fee;", "", "failed_external", RENT_PAID),
    ("import", "fees_c.first = fees_c.second = 0;", "", "succeeded_external", PAYS),
    ("import", "make_refint(fees_c.first)", "make_refint(fees_c.first / 2)", "fined_external", PAYS),
    ("paid", "total_fees += in_fwd_fee;", "", "failed_external", FEES),
    ("collate", "    if (!trans->compute_phase->accepted) {\n      if (external) {",
     "    if (!trans->compute_phase->accepted) {\n      if (external && trans->compute_phase->skip_reason == block::ComputePhase::sk_none) {",
     "skipped_external", TAKEN_IN),
    ("validate", "    if (external) {\n", "    if (external && trs->bounce_enabled) {\n", "skipped_external", TAKEN_IN),
    ("storage", "last_paid = res->last_paid_updated = (res->is_special ? 0 : now);", "last_paid = res->last_paid_updated = now;",
     "failed_special_plain", LAST_PAID),
    ("storage", "    if (!res->is_special) {", "    if (true) {", "failed_special_bounce", RENT_DUE),
    ("storage", "(res->is_special ? 0 : now)", "(res->is_special ? account.last_paid : now)", "failed_special_plain", LAST_PAID),
    ("import", "make_refint(fees_c.first)", "make_refint(fees_c.second)", "failed_external", RENT_PAID),
    ("import", "make_refint(fees_c.first)", "make_refint((unsigned)fees_c.first)", "failed_external", PAYS, "--bitwuzla"),
    ("import", "msg_balance_remaining.set_zero();", "", "failed_external", KNOWN),
    ("arrives", "(account.status == Account::acc_nonexist ? Account::acc_uninit : account.status)", "account.status",
     "failed_plain_collated", STATUS),
    ("arrives", "acc_status == Account::acc_frozen", "acc_status != Account::acc_frozen", "failed_plain_checked",
     ("follows", "t.frozen_hash == (status == Account::acc_frozen ? t.account.state_hash : 0)")),
    ("credited", "!external", "true", "failed_external", CREDITED),
    ("limits", "if (account.is_special) {", "if (false) {", "outgrown_special_plain", SUCCESS),
    ("limits", "new_data = old_data;", "", "outgrown_plain_collated", PUT_BACK),
    ("limits", "new_code = old_code;", "", "outgrown_plain_checked", PUT_BACK),
    ("limits", "      new_library = old_library;\n", "", "outgrown_plain_collated", LIBRARIES),
    ("fine", "      if (ap.need_bounce_on_fail) {", "      new_library = old_library;\n      if (ap.need_bounce_on_fail) {",
     "fined_plain_checked", LIBRARIES),
    ("limits", "      new_account_storage_stat = {};\n", "", "outgrown_plain_checked", ("follows", "t.new_account_storage_stat == !above")),
    ("fine", "      if (ap.need_bounce_on_fail) {", "      end_lt = ap.end_lt;\n      if (ap.need_bounce_on_fail) {",
     "fined_plain_collated", ("follows", "outcome >= outgrown || t.end_lt == t.start_lt + 1")),
    ("storage", "last_paid = res->last_paid_updated = (res->is_special ? 0 : now);",
     "res->last_paid_updated = (res->is_special ? 0 : now);\n  if (!res->is_special) {\n    last_paid = now;\n  }",
     "failed_special_plain", LAST_PAID),
    ("storage", "compute_storage_fees(now, *(cfg.pricing))", "compute_storage_fees(last_paid, *(cfg.pricing))",
     "skipped_plain_collated", ("compute_storage_fees", "time == asked")),
    ("credit", "credit_phase->due_fees_collected = td::zero_refint();", "credit_phase->due_fees_collected = due_payment;",
     "skipped_plain_checked", ("follows", "external || amount(t.credit_phase->due_fees_collected) == 0")),
    ("credit", "balance += msg_balance_remaining;", "balance += msg_balance_remaining.tomis;", "skipped_plain_collated",
     ("follows", "t.funds.extra == together && t.value_seen.extra == came")),
    ("credit", "credit_phase->credit = msg_balance_remaining;", "credit_phase->credit = msg_balance_remaining.tomis;",
     "failed_plain_collated", ("follows", "external || t.credit_phase->credit.extra == came")),
    ("storage", "msg_balance_remaining.tomis = balance.tomis;", "msg_balance_remaining = balance;", "failed_plain_checked",
     ("follows", "t.funds.extra == together && t.value_seen.extra == came")),
    ("storage", "  total_fees += res->fees_collected;",
     "  total_fees += res->fees_collected;\n  total_fees += block::CurrencyCollection{0, balance.extra};",
     "failed_bounce_collated", ("follows", "t.total_fees.extra.is_null()")),
    ("bounce", "balance -= msg_balance;", "balance -= msg_balance.tomis;", "skipped_bounce_checked",
     ("follows", "outcome == succeeded || static_cast<u128>(t.balance.extra.one) == stays")),
    ("bounce", "balance -= msg_balance;", "balance -= msg_balance;\n  msg_balance.extra.clear();", "failed_bounce_collated", BACK),
    ("fine", "msg_balance_remaining = msg_balance_remaining_before_actions;",
     "msg_balance_remaining.tomis = msg_balance_remaining_before_actions.tomis;", "returned_bounce_collated", BACK),
    ("done", "msg_balance_remaining = msg_balance_remaining_before_actions;",
     "msg_balance_remaining.tomis = msg_balance_remaining_before_actions.tomis;", "outgrown_bounce_checked", BACK),
    ("done", "balance = ap.remaining_balance;", "balance.tomis = ap.remaining_balance.tomis;", "succeeded_plain_collated",
     ("follows", "t.balance.extra == (outcome == succeeded ? t.in.extras_left : goes_back ? had : together)")),
)  # fmt: skip


def between(path: str, start: str, stop: str) -> str:
    """The text of the node from the only `start` to the only `stop` after it."""
    text = (ROOT / path).read_text()
    if text.count(start) != 1 or text[text.index(start) :].count(stop) != 1:
        fail(f"unique boundaries in {path}: {start.strip()}")
    start_at = text.index(start)
    return text[start_at : text.index(stop, start_at)]


def function(path: str, start: str) -> str:
    """The function of the node with the only head `start`, to its closing brace."""
    text = (ROOT / path).read_text()
    if text.count(start) != 1:
        fail(f"one function in {path}: {start}")
    start_at = text.index(start)
    return text[start_at : text.index("\n}\n", start_at) + 3]


def refuted(code: int, output: str, source: Source, expected: tuple[str, str]) -> bool:
    """Require the named assertion in the solver's per-file results for this harness."""
    if code != 1 or output.count("VERIFICATION FAILED") != 1 or "VERIFICATION SUCCESSFUL" in output:
        return False
    function, assertion = expected
    header = f"{FORMAL / 'esbmc' / source.proofs}, function {function}"
    failed = re.compile(
        rf"  FAILED +\[{re.escape(function)}\.assertion\.\d+\] +line +\d+  assertion {re.escape(assertion)}"
    )
    in_function = False
    for line in output.splitlines():
        if line and not line.startswith(" "):
            in_function = line == header
        elif in_function and failed.fullmatch(line):
            return True
    return False


def receiving(broken: bool) -> None:
    node = "crypto/block/transaction.cpp"
    # The end of the action phase, from where no action is left.
    done = "  if (cfg.action_fine_enabled) {\n    ap.total_action_fees += ap.action_fine;"
    actions = function(node, "bool Transaction::prepare_action_phase(")
    if actions.count(done) != 1:
        fail(f"one end of the action phase in {node}")
    parts = {
        "cap": between(node, "td::RefInt256 cap_failed_action_fine(", "bool reject_deploy_with_libraries("),
        "storage": function(node, "bool Transaction::prepare_storage_phase("),
        "default": between(
            "crypto/block/transaction.h",
            "bool prepare_storage_phase(const StoragePhaseConfig& cfg, bool force_collect = true, bool adjust_msg_value =",
            ");\n  bool prepare_credit_phase();",
        ).rpartition("=")[2],
        "credit": function(node, "bool Transaction::prepare_credit_phase("),
        "fine": between(
            node, '      LOG(DEBUG) << "invalid action " << ap.result_arg << " in action list: error',
            "    }\n  }\n\n  if (cfg.action_fine_enabled) {\n    ap.total_action_fees += ap.action_fine;",
        ),
        "done": actions[actions.index(done) :].removesuffix("}\n"),
        "bounce": between(
            node, "  // compute forwarding fees\n  bp.fwd_fees =", "  // serialize outbound message\n"
        ),
        "import": between(
            node, "      if (account.is_special) {\n        LOG(DEBUG) << \"computed fwd fees set to zero",
            "      // ...\n      break;\n    }\n    default:",
        ),
        "paid": between(
            node, "  total_fees += in_fwd_fee;\n", "  if (account.workchain == tos::masterchainId && cfg->mc_blackhole_addr"
        ),
        # The end of the constructor: what the transaction starts from.
        "arrives": between(
            node, "  end_lt = start_lt + 1;\n  acc_status = (account.status", "}\n\n/**\n * Unpacks the input message of a transaction.",
        ),
        "limits": between(
            node, "  CurrencyCollection msg_balance_remaining_before_actions = msg_balance_remaining;\n  td::Ref",
            "\n  int n = 0;\n  while (true) {\n    ap.action_list.push_back(list);",
        ),
        "credited": between(
            "validator/impl/validate-query.cpp", "      need_credit_phase = !external;\n",
            "      break;\n    }\n    case block::gen::TransactionDescr::trans_storage:",
        ),
        "collate": between(
            "validator/impl/collator.cpp", "    if (trans->bounce_enabled) {\n",
            "    if (!trans->serialize(*serialize_cfg)) {",
        ),
        "validate": between(
            "validator/impl/validate-query.cpp", "  if (trs->bounce_enabled) {\n",
            "  if (!trs->serialize(vq_.serialize_cfg_)) {",
        ),
    }  # fmt: skip
    source = Source("receiving.cpp", ROOT / "crypto", node, ((),), 16)
    with tempfile.TemporaryDirectory() as tmp:

        def write() -> None:
            for name, text in parts.items():
                # The bodies stand inside of the model of the class.
                (Path(tmp) / f"{name}.inc").write_text(text.replace("bool Transaction::", "bool "))

        write()
        if not broken:
            for harness, *options in [(name, "--ir") for name in RECEIVING] + BIT_PRECISE:
                code, output = source.esbmc(harness, Path(tmp), *options, "-I", str(source.root))
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"receiving: {harness} {options}", output)
            print(
                f"bounded: {len(RECEIVING)} proofs in integers and {len(BIT_PRECISE)} with widths over the receiving side in block/transaction.cpp"
            )
            return
        for harness in RECEIVING:
            code, output = source.esbmc(
                harness, Path(tmp), "--ir", "-I", str(source.root), "-D", "REACHABLE"
            )
            if not refuted(code, output, source, ("follows", "!hard_case")):
                fail(f"receiving: {harness} reaches the hard case", output)
        for name, old, new, harness, expected, *options in RECEIVING_MUTANTS:
            replace_once(Path(tmp) / f"{name}.inc", old, new)
            options = options or ["--ir"]
            code, output = source.esbmc(harness, Path(tmp), *options, "-I", str(source.root))
            if not refuted(code, output, source, expected):
                # An error can break several assertions, and the solver may find another one first. A verdict
                # on each of them takes longer, so it is asked for only then.
                options = [*options, "--multi-property"]
                code, output = source.esbmc(harness, Path(tmp), *options, "-I", str(source.root))
            if not refuted(code, output, source, expected):
                fail(f"receiving: {harness} refutes `{new or old}`", output)
            write()


# The form that a message goes back in, and how far the message that came had got.
RETURNED = [
    f"{form}_{phase}"
    for form in ("empty", "shortened", "idle_flag", "root", "full")
    for phase in ("not_run", "ran", "acted")
]
# Fragment, edit, harness and required property.
RETURNED_MUTANTS = (
    ("flags", "new_bounce_format = in_msg_extra_flags->get_bit(0)", "new_bounce_format = in_msg_extra_flags->get_bit(1)",
     "idle_flag_not_run", ("goes_back", "vm::counted.count == (is_new ? 2 : 0)")),
    ("mask", "= 3;", "= 1;", "full_not_run", ("goes_back", "holds(message, 5, kAmount, flags, block::tlb::width(flags))")),
    ("bounce", "if (new_bounce_format_full_body) {", "if (!new_bounce_format_full_body) {", "root_not_run",
     ("goes_back", "pieces[original] == 1 && holds(original, 0, is_full ? kBody : kBodyRoot, 0, vm::had_bits)")),
    ("bounce", "store_long(in_msg_info.created_lt, 64)", "store_long(start_lt, 64)", "full_ran",
     ("goes_back", "holds(told, 1, kNumber, static_cast<long long>(came.created_lt), 64)")),
    ("bounce", "-compute_phase->skip_reason", "compute_phase->skip_reason", "root_not_run",
     ("goes_back", "holds(body, 4, kNumber, static_cast<std::uint32_t>(code), 32)")),
    ("bounce", "action_phase->result_code", "compute_phase->exit_code", "full_acted",
     ("goes_back", "holds(body, 4, kNumber, static_cast<std::uint32_t>(code), 32)")),
    ("bounce", "body.store_long(1, 8); ", "body.store_long(2, 8); ", "root_ran",
     ("goes_back", "holds(body, 3, kNumber, phase, 8)")),
    ("bounce", "body.store_long(compute_phase->vm_steps, 32)", "body.store_long(compute_phase->gas_used, 32)", "full_ran",
     ("goes_back", "!ran || holds(body, 7, kNumber, static_cast<std::uint32_t>(before.compute_phase.held.vm_steps), 32)")),
    ("bounce", "std::min((int)cs.size(), cfg.bounce_msg_body)", "std::min((int)cs.size(), cfg.bounce_msg_body - 8)",
     "shortened_not_run",
     ("goes_back", "bits_of[body] == bits && below[body] == (is_new ? 2U : 0U)")),
    ("bounce", "std::swap(info.src, info.dest);", "", "empty_not_run", ("check_rewrite_dest_addr", "dest.kind == kSource")),
    ("bounce", "to_mc || account.is_masterchain()", "to_mc", "empty_ran", ("compute_fwd_fees", "master == dearer")),
    ("bounce", "cfg.global_version < 13", "cfg.global_version <= 13", "empty_not_run",
     ("goes_back", "vm::counted_extras == pays_extras")),
    ("bounce", "sstat.add_used_storage(body.get_refs());", "sstat.add_used_storage(vm::Refs{});", "root_ran",
     ("goes_back", "vm::counted.count == (is_new ? 2 : 0)")),
    ("bounce", "msg_balance.tomis->to_long() < (long long)bp.fwd_fees", "msg_balance.tomis->to_long() <= (long long)bp.fwd_fees",
     "empty_not_run", ("goes_back", "t.bounce_phase->nofunds == (funds < static_cast<__int128>(price))")),
    ("bounce", "store_long_bool(5, 4)", "store_long_bool(4, 4)", "shortened_ran", ("goes_back", "holds(message, 0, kNumber, 5, 4)")),
    ("bounce", "start_lt + 1 + out_msgs.size()", "start_lt + 1", "shortened_ran",
     ("goes_back", "holds(message, 7, kNumber, static_cast<long long>(before.start_lt + 1 + before.out_msgs.count), 64)")),
    ("bounce", "end_lt++;", "", "empty_not_run", ("goes_back", "t.end_lt == before.end_lt + 1")),
    ("bounce", "bp.fwd_fees -= bp.fwd_fees_collected;", "", "empty_not_run",
     ("goes_back", "holds(message, 6, kAmount, price - first, block::tlb::width(price - first))")),
    ("bounce", "bp.msg_bits = sstat.bits;\n  bp.msg_cells = sstat.cells;", "bp.msg_bits = sstat.cells;\n  bp.msg_cells = sstat.bits;",
     "root_ran", ("goes_back", "t.bounce_phase->msg_cells == vm::all_cells && t.bounce_phase->msg_bits == vm::all_bits")),
    ("bounce", "compute_fwd_fees(sstat.cells, sstat.bits)", "compute_fwd_fees(sstat.bits, sstat.cells)", "root_ran",
     ("compute_fwd_fees", "cells == vm::all_cells && bits == vm::all_bits")),
    ("bounce", "info.value->prefetch_ref()", "0", "shortened_ran",
     ("goes_back", "vm::extras_cell == (pays_extras && extras ? -kExtras : 0)")),
    ("bounce", "if (!check_rewrite_dest_addr(info.dest,", "auto asked = info.dest;\n  if (!check_rewrite_dest_addr(asked,", "root_ran",
     ("goes_back", "holds(message, 2, kRewritten, 0, 267)")),
    ("bounce", "cb.can_extend_by(1 + body.size(), body.size_refs())", "true", "shortened_not_run",
     ("put", "bits_of[id] + bits <= 1023 && below[id] + refs <= 4 && pieces[id] < kPieces")),
    ("bounce", "cb.can_extend_by(1 + body.size(), body.size_refs())", "false", "full_not_run",
     ("goes_back", "pieces[message] == 12 && holds(message, 10, kNumber, !stays, 1)")),
)  # fmt: skip


def returned(broken: bool) -> None:
    node = "crypto/block/transaction.cpp"
    bounce = function(node, "bool Transaction::prepare_bounce_phase(")
    log = between(node, "  if (verbosity > 2) {\n    FLOG(INFO) {\n      sb << \"generated bounced message: \";",
                  "  out_msgs.push_back(bp.out_msg);\n  bp.ok = true;")  # fmt: skip
    mask = re.findall(
        r"^constexpr int EXTRA_FLAGS_VALID_MASK .*$",
        (ROOT / "tol/extra-flags-constants.h").read_text(),
        re.M,
    )
    reasons = re.findall(
        r"^struct ComputePhase \{\n(  enum \{.*\};)$",
        (ROOT / "crypto/block/transaction.h").read_text(),
        re.M,
    )
    if bounce.count(log) != 1 or len(mask) != 1 or len(reasons) != 1:
        fail("one log, one mask and one list of reasons for a returned message")
    parts = {
        "bounce": bounce.replace(log, "").replace("bool Transaction::", "bool "),
        "flags": between(node, "        new_bounce_format = in_msg_extra_flags->get_bit(0);", "      } else {\n        // Legacy: extra_flags"),
        "mask": mask[0] + "\n",
        "reasons": reasons[0] + "\n",
    }  # fmt: skip
    source = Source("returned.cpp", ROOT / "crypto", node, ((),), 0)
    with tempfile.TemporaryDirectory() as tmp:

        def run_one(harness: str, *options: str) -> tuple[int, str]:
            return source.esbmc(harness, Path(tmp), "--bitwuzla", "--unwind", "17", *options)

        def write() -> None:
            for name, text in parts.items():
                (Path(tmp) / f"{name}.inc").write_text(text)

        write()
        if not broken:
            for harness in RETURNED:
                code, output = run_one(harness)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"returned: {harness}", output)
            print(
                f"bounded: {len(RETURNED)} proofs over a message that goes back in block/transaction.cpp"
            )
            return
        for harness in RETURNED:
            code, output = run_one(harness, "-D", "REACHABLE")
            if not refuted(code, output, source, ("goes_back", "!hard_case")):
                fail(f"returned: {harness} reaches the hard case", output)
        for name, old, new, harness, expected in RETURNED_MUTANTS:
            replace_once(Path(tmp) / f"{name}.inc", old, new)
            code, output = run_one(harness)
            if not refuted(code, output, source, expected):
                fail(f"returned: {harness} refutes `{new or old}`", output)
            write()


# Every order that the pool can get, and what is not one.
POOL = ("deposit", "transfer", "payment", "top_up", "came_back", "not_of_the_pool", "no_order")
# File, constants and functions of the contract, in the order in which they are used.
POOL_TEXT = (
    ("shielded/state.fc", ("state_magic", "state_version", "index_sentinel"),
     ("commitment_room_require", "recovery_reservation_consume", "state_parse", "state_build")),
    ("shielded/transact.fc", (), ("transact_parse",)),
    ("shielded/payout.fc", ("payout_bounce_flags",),
     ("payout_message", "payout_forward_fee", "payout_require_solvent", "payout_new_liability")),
    ("shielded/recovery.fc", ("recovery_envelope_tag",), ("recovery_charge_at", "recovery_note_body")),
    ("tos-shielded-pool-v1.fc",
     ("op_deposit", "op_transact", "op_reserve_topup", "topup_gas_ceiling", "deposit_gas_ceiling",
      "transact_gas_ceiling", "bounce_gas_ceiling"),
     ("handle_deposit", "handle_transact", "handle_reserve_topup", "handle_bounce", "recv_internal",
      "recv_external", "native_liability", "reserve_floor", "reserved_recovery_leaves", "backed")),
)  # fmt: skip


# These give nothing back and are models in the proof. The compiler would leave out a call if they were not impure.
POOL_MODELS = (
    ("shielded/auth.fc", "check_intent_validity"),
    ("shielded/anchors.fc", "anchor_require_valid"),
    ("shielded/groth16.fc", "groth16_require_valid"),
    ("shielded/recovery.fc", "recovery_require_authentic"),
)
MAIN = "tos-shielded-pool-v1.fc"
NOTE = ("ends", "in.order != kDeposit || (in.knows_amount && out.note == out.coins[0])")
OWED = ("is_state", "holds(s, 8, owed_after(), kCoins)")
HELD = ("is_state", "holds(s, 4, held, 32)")
ENOUGH = ("ends", "room() && is_backed()")
RECOVERED = ("ends", "was.held > 0 && (!note || is_backed())")
PAYABLE = ("ends", "payable() && in.knows_amount && out.coins[1] == in.agreed")
RESERVED = ("ends", "out.reserve == owed_after() + was.floor && out.mode == 17")
LEAF = (
    "note_commitment",
    'out.appended < 3 && body == out.bodies[static_cast<int>(out.appended)] && "the note of the leaf"',
)
BODY = (
    "note_body_commitment",
    "owner == out.owner && data == (in.order == kDeposit ? out.data[0] : out.recovery_data)",
)
MESSAGE = (
    "ends",
    "holds(m, 0, 24, 6) && holds(m, 1, out.recipient, kAddress) && holds(m, 2, out.coins[0], kCoins)",
)
# File, edit, harness and required property.
POOL_MUTANTS = (
    (MAIN, "  throw_unless(202, config_has_denomination(config, deposit_amount));\n", "", "deposit", NOTE),
    (MAIN, "msg_value >= deposit_amount + get_compute_fee(0, deposit_gas_ceiling())", "msg_value >= deposit_amount", "deposit",
     ("ends", "funded()")),
    (MAIN, "note_body_commitment(owner_commitment, deposit_amount, data_hash)",
     "note_body_commitment(owner_commitment, msg_value, data_hash)", "deposit", NOTE),
    (MAIN, "native_liability + deposit_amount", "native_liability", "deposit", OWED),
    (MAIN, "balance - get_compute_fee(0, deposit_gas_ceiling()) >= new_liability", "balance >= new_liability", "deposit", ENOUGH),
    ("shielded/state.fc", "    next_index + ordinary_outputs + reserved + new_reservations", "    next_index + ordinary_outputs", "deposit",
     ("refuse", "code != 180 && code != 181 && code != 182")),
    (MAIN, "  throw_unless(203, msg_value >= get_compute_fee(0, transact_gas_ceiling()));\n", "", "transfer", ("ends", "funded()")),
    (MAIN, "balance - get_compute_fee(0, transact_gas_ceiling()) >= native_liability", "balance >= native_liability", "transfer", ENOUGH),
    (MAIN, "  groth16_require_valid(vk, proof_a, proof_b, proof_c, inputs);\n", "", "transfer",
     ("ends", "out.anchored && out.authorized && out.proved && out.inserted == 2")),
    (MAIN, "imt_insert(temp_nullifier_root, temp_nullifier_next, nullifier_1, witness_1)",
     "imt_insert(nullifier_root, nullifier_next_index, nullifier_1, witness_1)", "transfer",
     ("imt_insert", "root == (out.inserted ? out.null_root : was.null_root) && next == (out.inserted ? out.null_next : was.null_next)")),
    (MAIN, "note_commitment(note_body_2, leaf_index + 2)", "note_commitment(note_body_2, leaf_index + 1)", "transfer",
     ("frontier_append", "index == was.used + out.appended && leaf == out.leaf && out.leaf_at == index")),
    (MAIN, "                                  public_amount_out, withdrawal_fee,\n", "                                  withdrawal_fee, public_amount_out,\n",
     "payment", ("public_inputs_of", "amount == out.coins[0] && fee == out.coins[1] && recipient.at == out.recipient")),
    (MAIN, "    throw_unless(202, config_has_denomination(config, public_amount_out));\n", "", "payment", PAYABLE),
    ("shielded/payout.fc", "withdrawal_fee == config_withdrawal_fee", "withdrawal_fee >= config_withdrawal_fee", "payment", PAYABLE),
    ("shielded/payout.fc", "withdrawal_fee >= payout_forward_fee(body)", "withdrawal_fee >= 0", "payment", PAYABLE),
    ("shielded/payout.fc", "native_liability >= public_amount_out + withdrawal_fee", "native_liability >= public_amount_out", "payment", PAYABLE),
    ("shielded/payout.fc", "return native_liability - public_amount_out - withdrawal_fee;", "return native_liability - public_amount_out;",
     "payment", OWED),
    (MAIN, "raw_reserve(native_liability + reserve_floor, 0)", "raw_reserve(native_liability, 0)", "payment", RESERVED),
    (MAIN, "payout), 17);", "payout), 1);", "payment", RESERVED),
    (MAIN, "payout_message(recipient, public_amount_out, payout)", "payout_message(recipient, public_amount_out + withdrawal_fee, payout)",
     "payment", MESSAGE),
    ("shielded/payout.fc", ".store_uint(0x18, 6)", ".store_uint(0x10, 6)", "payment", MESSAGE),
    (MAIN, "    reserved_recovery_leaves = reserved_recovery_leaves + new_reservations;\n", "", "payment", HELD),
    ("shielded/state.fc", "    .store_coins(native_liability)\n    .store_coins(reserve_floor)\n",
     "    .store_coins(reserve_floor)\n    .store_coins(native_liability)\n", "payment", OWED),
    (MAIN, "set_gas_limit(topup_gas_ceiling())", "set_gas_limit(deposit_gas_ceiling())", "top_up",
     ("ends", "!limited || (out.limit == out.asked && out.limit > 0)")),
    (MAIN, "int recovered_amount = msg_value - charge;", "int recovered_amount = msg_value;", "came_back",
     ("ends", "!note || out.note == static_cast<num>(note)")),
    (MAIN, "if (msg_value <= charge) {", "if (msg_value < charge) {", "came_back", ("ends", "out.appended == leaves")),
    (MAIN, "balance - get_compute_fee(0, bounce_gas_ceiling()) >= native_liability", "balance >= native_liability", "came_back", RECOVERED),
    ("shielded/state.fc", "return reserved - 1;", "return reserved;", "came_back", HELD),
    (MAIN, "  cell original = recovery_original_body(body);\n", "  accept_message();\n  cell original = recovery_original_body(body);\n",
     "came_back", ("accept_message", "out.authentic && !out.accepted")),
    (MAIN, "if (flags & 1) {", "if (flags & 2) {", "came_back", ("refuse", "code != 201 || in.order == kUnknown")),
    (MAIN, "return balance >= liability + reserve;", "return balance >= liability;", "answers",
     ("answers", "(backed() != 0) == rule(pool_rules::backed(in.balance, 0, was.owed, was.floor))")),
    # A leaf, a key, an anchor or an owner that is not the one that the proof is about.
    (MAIN, "int leaf = note_commitment(note_body, leaf_index);", "int leaf = note_commitment(owner_commitment, leaf_index);", "deposit", LEAF),
    (MAIN, "note_commitment(note_body_1, leaf_index + 1)", "note_commitment(note_body_0, leaf_index + 1)", "transfer", LEAF),
    (MAIN, "note_commitment(note_body, leaf_index));\n\n  ;; 11", "note_commitment(owner_commitment, leaf_index));\n\n  ;; 11", "came_back", LEAF),
    (MAIN, "note_body_commitment(owner_commitment, deposit_amount, data_hash)",
     "note_body_commitment(data_hash, deposit_amount, data_hash)", "deposit", BODY),
    (MAIN, "recovery_note_body(owner_commitment, recovered_amount", "recovery_note_body(query_id, recovered_amount", "came_back", BODY),
    (MAIN, "anchor_require_valid(anchors, anchor_kind, anchor_id, anchor_root,",
     "anchor_require_valid(anchors, anchor_kind, anchor_id, commitment_root,", "transfer",
     ("anchor_require_valid", 'kind == out.word[3] && id == out.word[4] && proved == out.anchor_root && "the anchor of the proof"')),
    (MAIN, "authorize_intent(public_key_0, signature_0, public_key_1, signature_1, intent_digest)",
     "authorize_intent(public_key_0, signature_0, public_key_0, signature_0, intent_digest)", "transfer",
     ("authorize_intent",
      "key_0.id == out.keys[0] && signature_0.id == out.keys[1] && key_1.id == out.keys[2] && signature_1.id == out.keys[3]")),
    (MAIN, "check_intent_validity(valid_until, now())", "check_intent_validity(now(), now())", "transfer",
     ("check_intent_validity", "at == in.now && until == out.word[5]")),
    (MAIN, "public_input_at(inputs, 16),\n                                public_input_at(inputs, 13),",
     "public_input_at(inputs, 13),\n                                public_input_at(inputs, 16),", "payment",
     ("payout_record", "recovery == 1016 && recipient == 1013")),
    # Gas for what is too short to be of the pool, and one more reason to refuse a return.
    (MAIN, "  if (body.slice_bits() < 32) {\n    return ();", "  if (body.slice_bits() < 32) {\n    accept_message();\n    return ();",
     "not_of_the_pool", ("accept_message", "out.authentic && !out.accepted")),
    (MAIN, "  int recovered_amount = msg_value - charge;",
     "  throw_unless(205, msg_value > charge + charge);\n  int recovered_amount = msg_value - charge;", "came_back",
     ("refuse",
      "code == 1 || code == 190 || code == 191 || (code >= 200 && code <= 204) || code == 230 || code == 237 || (code >= 242 && code <= 245)")),
)  # fmt: skip


def pool_text(edit: tuple[str, str, str] | None = None) -> str:
    """The contract as the proofs read it, with one edit in one file if there is one."""
    whole = ""
    for name, constants, functions in POOL_TEXT:
        text = (ROOT / "crypto/smartcont" / name).read_text()
        if edit and edit[0] == name:
            if text.count(edit[1]) != 1:
                fail(f"one `{edit[1]}` in {name}")
            text = text.replace(edit[1], edit[2])
        try:
            whole += "".join(func.constant(text, constant) for constant in constants)
            whole += "".join(func.function(text, function) for function in functions)
        except func.NotKnown as unknown:
            fail(f"{name} is read: {unknown}")
    for name, function in POOL_MODELS:
        text = (ROOT / "crypto/smartcont" / name).read_text()
        declared = re.findall(rf"^\(\) {function}\([^()]*\)([^{{;]*)\{{", text, re.M)
        if len(declared) != 1 or "impure" not in declared[0].split():
            fail(f"{function} in {name} is impure")
    return whole


def pool(broken: bool) -> None:
    source = Source("pool.cpp", ROOT / "crypto", "smartcont/tos-shielded-pool-v1.fc", ((),), 10)
    with tempfile.TemporaryDirectory() as tmp:

        def run_one(harness: str, *options: str) -> tuple[int, str]:
            return source.esbmc(
                harness, Path(tmp), "--bitwuzla", "--overflow-check", "--unwind", "14", *options
            )

        text = Path(tmp) / "pool.inc"
        text.write_text(pool_text())
        if not broken:
            for harness in source.harnesses():
                code, output = run_one(harness)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"pool: {harness}", output)
            print("bounded: 10 proofs over the shielded pool contract")
            return
        for harness in POOL:
            code, output = run_one(harness, "-D", "REACHABLE")
            if not refuted(code, output, source, ("ends", "!hard_case")):
                fail(f"pool: {harness} reaches its end", output)
        payout = (ROOT / "crypto/smartcont/shielded/payout.fc").read_text()
        silent = re.sub(r"(\(\) payout_require_solvent\([^()]*\)) impure", r"\1", payout)
        try:
            func.function(silent, "payout_require_solvent")
        except func.NotKnown:
            pass
        else:
            fail("pool: a check that the compiler would leave out is refused")
        for name, old, new, harness, expected in POOL_MUTANTS:
            text.write_text(pool_text((name, old, new)))
            code, output = run_one(harness, "--multi-property")
            if not refuted(code, output, source, expected):
                fail(f"pool: {harness} refutes `{new or old}`", output)


# What the validator checks of the money of a block, and the arithmetic it does it with.
BLOCK_CPP = "crypto/block/block.cpp"
PARSE_CPP = "crypto/block/block-parse.cpp"
QUERY_CPP = "validator/impl/validate-query.cpp"
CONFIG_H = "crypto/block/mc-config.h"
CURRENCY = (
    "bool CurrencyCollection::operator==(const CurrencyCollection& other) const {",
    "bool CurrencyCollection::add(const CurrencyCollection& a, const CurrencyCollection& b, CurrencyCollection& c) {",
    "bool CurrencyCollection::add(const CurrencyCollection& a, CurrencyCollection&& b, CurrencyCollection& c) {",
    "bool CurrencyCollection::sub(const CurrencyCollection& a, const CurrencyCollection& b, CurrencyCollection& c) {",
    "bool CurrencyCollection::sub(const CurrencyCollection& a, CurrencyCollection&& b, CurrencyCollection& c) {",
    "CurrencyCollection& CurrencyCollection::operator+=(const CurrencyCollection& other) {",
    "CurrencyCollection& CurrencyCollection::operator+=(CurrencyCollection&& other) {",
    "CurrencyCollection CurrencyCollection::operator+(const CurrencyCollection& other) const {",
    "CurrencyCollection CurrencyCollection::operator+(CurrencyCollection&& other) const {",
    "CurrencyCollection CurrencyCollection::operator+(td::RefInt256 other_tomis) {",
    "CurrencyCollection CurrencyCollection::operator-(const CurrencyCollection& other) const {",
    "CurrencyCollection CurrencyCollection::operator-(CurrencyCollection&& other) const {",
    "bool ValueFlow::validate() const {",
)
BLOCK = Source("block.cpp", ROOT, BLOCK_CPP, ((),), 3)
COUNTED = Source("counted.cpp", ROOT, PARSE_CPP, ((),), 3)


def block_texts(edit: tuple[str, str, str] | None = None) -> dict[str, str]:
    """The pieces of the node that the proofs over a block include, with one edit in one file if there is one."""
    texts = {}
    for path in (BLOCK_CPP, PARSE_CPP, QUERY_CPP, CONFIG_H):
        text = (ROOT / path).read_text()
        if edit and edit[0] == path:
            if text.count(edit[1]) != 1:
                fail(f"one `{edit[1]}` in {path}")
            text = text.replace(edit[1], edit[2])
        texts[path] = text

    def piece(path: str, start: str, stop: str, *, closing: bool = False) -> str:
        text = texts[path]
        if text.count(start) != 1 or stop not in text[text.index(start) :]:
            fail(f"unique boundaries in {path}: {start.strip()}")
        start_at = text.index(start)
        return text[start_at : text.index(stop, start_at) + (len(stop) if closing else 0)]

    def whole(path: str, start: str) -> str:
        return piece(path, start, "\n}\n", closing=True)

    def member(start: str) -> str:
        return piece(CONFIG_H, start, "\n  }\n", closing=True)

    query = "bool ValidateQuery::"
    shards = piece(
        QUERY_CPP,
        "  block::gen::ShardFeeCreated::Record fc;\n  block::CurrencyCollection fees_imported;\n",
        "  // ^[ prev_blk_signatures",
    )
    state = piece(
        QUERY_CPP,
        "  block::CurrencyCollection total_balance, total_validator_fees, old_total",
        "  // libraries:(HashmapE 256 LibDescr)",
    )
    one = "  td::RefInt256 calculate_burned_fees(const td::RefInt256& x) const {"
    return {
        "burning.inc": member(one)
        + member("  CurrencyCollection calculate_burned_fees(const CurrencyCollection& x) const {"),
        "burnt.inc": member(one),
        "flow.inc": "namespace block {\n"
        + "".join(whole(BLOCK_CPP, start) for start in CURRENCY)
        + "}  // namespace block\n"
        + whole(QUERY_CPP, query + "unpack_precheck_value_flow(Ref<vm::Cell> value_flow_root) {")
        + whole(QUERY_CPP, query + "postcheck_value_flow() {")
        + query
        + "shard_fees() {\n"
        + shards
        + "  return true;\n}\n"
        + query
        + "new_state(NewState info) {\n"
        + state
        + "  return true;\n}\n",
        "counted.inc": whole(PARSE_CPP, "static td::RefInt256 get_ihr_fee(")
        + whole(PARSE_CPP, "bool InMsg::get_import_fees(")
        + whole(PARSE_CPP, "bool OutMsg::get_export_value("),
    }


RIGHT = ("flow", '(!taken || right) && "a block that is accepted has the flow of the rules"')
HONEST = (
    "flow",
    '(taken || !right || !all_read) && "a block with the flow of the rules is not refused"',
)
PART = ("operator/", 'p.x.value() == part.of && "what the burned part is of"')
BLOCK_MUTANTS = (
    # What is less than nothing is taken for an amount.
    (
        BLOCK_CPP,
        "(c.tomis = a.tomis - b.tomis).not_null() && c.tomis->is_valid() &&\n          td::sgn(c.tomis) >= 0 &&",
        "(c.tomis = a.tomis - b.tomis).not_null() && c.tomis->is_valid() &&",
        "masterchain",
        RIGHT,
    ),
    (BLOCK_CPP, "imported + fees_imported + created", "imported + created", "masterchain", RIGHT),
    (BLOCK_CPP, "created + minted + recovered ==", "created + minted ==", "masterchain", RIGHT),
    (
        BLOCK_CPP,
        "exported + fees_collected + burned;",
        "exported + fees_collected;",
        "masterchain",
        RIGHT,
    ),
    (BLOCK_CPP, "from_prev_blk + imported", "imported", "basechain", RIGHT),
    (
        BLOCK_CPP,
        "(extra.is_null() || extra->get_hash() == other.extra->get_hash())",
        "true",
        "basechain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (!is_masterchain() && !value_flow_.minted.is_zero()) {",
        "if (false) {",
        "basechain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (!is_masterchain() && !value_flow_.recovered.is_zero()) {",
        "if (false) {",
        "basechain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (!value_flow_.fees_imported.is_zero() && !is_masterchain()) {",
        "if (false) {",
        "basechain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (value_flow_.minted.tomis.not_null() && td::sgn(value_flow_.minted.tomis) != 0) {",
        "if (false) {",
        "masterchain",
        RIGHT,
    ),
    (QUERY_CPP, "if (value_flow_.minted != to_mint) {", "if (false) {", "masterchain", RIGHT),
    (
        QUERY_CPP,
        "if (!value_flow_.recovered.is_zero() && recover_create_msg_.is_null()) {",
        "if (false) {",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (value_flow_.minted.is_zero() && mint_msg_.not_null()) {",
        "if (false) {",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "    create_fee = masterchain_create_fee_;",
        "    create_fee = basechain_create_fee_;",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "    create_fee = td::make_refint(0);",
        "    create_fee = basechain_create_fee_;",
        "other_chain",
        RIGHT,
    ),
    (QUERY_CPP, "if (cc != value_flow_.from_prev_blk) {", "if (false) {", "basechain", RIGHT),
    (QUERY_CPP, "if (cc != value_flow_.to_next_blk) {", "if (false) {", "basechain", RIGHT),
    (QUERY_CPP, "if (cc != value_flow_.imported) {", "if (false) {", "basechain", RIGHT),
    (QUERY_CPP, "if (cc != value_flow_.exported) {", "if (false) {", "basechain", RIGHT),
    (
        QUERY_CPP,
        "if (fees_imported != value_flow_.fees_imported) {",
        "if (false) {",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "calculate_burned_fees(transaction_fees_ + import_fees_);",
        "calculate_burned_fees(transaction_fees_);",
        "masterchain",
        PART,
    ),
    (
        QUERY_CPP,
        "calculate_burned_fees(fees_imported - import_created_);",
        "calculate_burned_fees(fees_imported);",
        "masterchain",
        PART,
    ),
    (
        QUERY_CPP,
        "value_flow_.created + transaction_fees_ + import_fees_ - fees_burned_;",
        "value_flow_.created + transaction_fees_ + import_fees_;",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (value_flow_.fees_collected != expected_fees) {",
        "if (false) {",
        "basechain",
        RIGHT,
    ),
    (QUERY_CPP, "if (total_burned_ != value_flow_.burned) {", "if (false) {", "masterchain", RIGHT),
    (
        QUERY_CPP,
        "if (total_balance != value_flow_.to_next_blk) {",
        "if (false) {",
        "basechain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "if (total_validator_fees + value_flow_.recovered != old_total_validator_fees + value_flow_.fees_collected) {",
        "if (total_validator_fees != old_total_validator_fees + value_flow_.fees_collected) {",
        "masterchain",
        RIGHT,
    ),
    (
        QUERY_CPP,
        "  total_burned_ += x;\n  fees_burned_ += x;\n",
        "  fees_burned_ += x;\n",
        "masterchain",
        HONEST,
    ),
)
COUNTED_AS = ("came", 'counted == allowed && "which records are counted"')
CAME_FEE = (
    "came",
    'static_cast<u128>(cb.put[0]) == block_rules::import_fee(way, left, charge) && "the fees of a message that came"',
)
CAME = (
    "came",
    'static_cast<u128>(cb.put[1]) == block_rules::imported(way, m.value, left) && "what came with a message"',
)
WENT = (
    "went",
    'static_cast<u128>(cb.put[0]) == (queued ? block_rules::exported(m.value, m.left) : 0) && "what went with a message"',
)
COUNTED_MUTANTS = (
    (PARSE_CPP, "!(cmp(fwd_fee, fwd_fee_remaining)))) {", "true)) {", "came", COUNTED_AS),
    (PARSE_CPP, "cmp(transit_fee, fwd_fee_remaining) <= 0)) {", "true)) {", "came", COUNTED_AS),
    (
        PARSE_CPP,
        "t_Tomis.store_integer_ref(cb, std::move(transit_fee))",
        "t_Tomis.store_integer_ref(cb, fwd_fee_remaining)",
        "came",
        CAME_FEE,
    ),
    (
        PARSE_CPP,
        "cb.append_cellslice_bool(t_Tomis.fetch(cs))  // fees_collected := fwd_fees\n               && t_CurrencyCollection.null_value(cb);",
        "t_Tomis.fetch(cs).not_null() && t_ImportFees.null_value(cb);",
        "came",
        CAME_FEE,
    ),
    (
        PARSE_CPP,
        "               t_Tomis.store_integer_ref(cb, value_tomis + ihr_fee + fwd_fee_remaining) &&\n               cb.append_cellslice_bool(std::move(msg_info.value));",
        "               t_Tomis.store_integer_ref(cb, value_tomis + ihr_fee) &&\n               cb.append_cellslice_bool(std::move(msg_info.value));",
        "went",
        WENT,
    ),
    (
        PARSE_CPP,
        "    case msg_export_deferred_tr:  // internal message from DispatchQueue, queued\n      int tag_len",
        "      return cs.have(3, 2) && t_CurrencyCollection.null_value(cb);\n    case msg_export_deferred_tr:  // internal message from DispatchQueue, queued\n      int tag_len",
        "went",
        WENT,
    ),
    (
        PARSE_CPP,
        "  return global_version >= 12 ? td::zero_refint()",
        "  return global_version >= 13 ? td::zero_refint()",
        "went",
        WENT,
    ),
    (
        CONFIG_H,
        "return x * fee_burn_num / td::make_refint(fee_burn_denom);",
        "return (x * fee_burn_num + td::make_refint(fee_burn_denom - 1)) / td::make_refint(fee_burn_denom);",
        "burned_part",
        (
            "burned_part",
            "part.there && static_cast<u128>(part.n) == block_rules::burnt(config.fee_burn_num, config.fee_burn_denom, fees)"
            ' && "what is burned"',
        ),
    ),
)


def block(broken: bool) -> None:
    with tempfile.TemporaryDirectory() as tmp:

        def write(edit: tuple[str, str, str] | None = None) -> None:
            for name, text in block_texts(edit).items():
                (Path(tmp) / name).write_text(text)

        def run_one(source: Source, harness: str, *options: str) -> tuple[int, str]:
            # Sums of a flow are linear arithmetic of integers; the part that is burned is a division, which only one
            # of the solvers sees to be the same on both sides.
            way = (
                ("--ir",)
                if source is BLOCK
                else (*(() if harness == "burned_part" else ("--bitwuzla",)), "--overflow-check")
            )
            return source.esbmc(harness, Path(tmp), *way, *options)

        write()
        if not broken:
            for source in (BLOCK, COUNTED):
                for harness in source.harnesses():
                    code, output = run_one(source, harness)
                    if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                        fail(f"block: {harness}", output)
            print("bounded: 6 proofs over the money of a block")
            return
        for source, harness, head in (
            *((BLOCK, harness, "hard_case") for harness in BLOCK.harnesses()),
            *((COUNTED, harness, "hard_case") for harness in COUNTED.harnesses()),
        ):
            code, output = run_one(source, harness, "-D", "REACHABLE")
            if not refuted(code, output, source, (head, '!"reached"')):
                fail(f"block: {harness} reaches its end", output)
        for source, mutants in ((BLOCK, BLOCK_MUTANTS), (COUNTED, COUNTED_MUTANTS)):
            for path, old, new, harness, expected in mutants:
                write((path, old, new))
                code, output = run_one(source, harness, "--multi-property")
                if not refuted(code, output, source, expected):
                    fail(f"block: {harness} refutes `{new or old}`", output)


# Which messages of its neighbours a shard has processed, and the walk of a validator over their queues.
BLOCK_H = "crypto/block/block.h"
SHARD_H = "tos/tos-shard.h"
BITS_H = "tdutils/td/utils/bits.h"
QUEUE = Source("queue.cpp", ROOT, BLOCK_CPP, ((),), 9)
WALK = Source("walk.cpp", ROOT, QUERY_CPP, ((),), 1)
SHARDS = (
    "inline bool shard_is_ancestor(ShardIdFull parent, ShardIdFull child) {",
    "inline bool shard_intersects(ShardId x, ShardId y) {",
    "inline ShardId shard_intersection(ShardId x, ShardId y) {",
    "inline ShardId shard_parent(ShardId shard) {",
    "inline ShardIdFull shard_parent(ShardIdFull shard) {",
    "inline bool shard_is_sibling(ShardId x, ShardId y) {",
    "inline bool shard_is_sibling(ShardIdFull x, ShardIdFull y) {",
)
PROCESSED = (
    "bool MsgProcessedUptoCollection::split(tos::ShardIdFull new_owner) {",
    "bool MsgProcessedUptoCollection::combine_with(const MsgProcessedUptoCollection& other) {",
    "bool MsgProcessedUpto::contains(const MsgProcessedUpto& other) const& {",
    "bool MsgProcessedUpto::contains(tos::ShardId other_shard, ",
    "bool MsgProcessedUptoCollection::is_reduced() const {",
    "bool MsgProcessedUptoCollection::contains(const MsgProcessedUpto& p_upto) const {",
    "bool MsgProcessedUptoCollection::contains(const MsgProcessedUptoCollection& other) const {",
    "const MsgProcessedUpto* MsgProcessedUptoCollection::is_simple_update_of(",
    "bool MsgProcessedUptoCollection::compactify() {",
    "bool MsgProcessedUpto::already_processed(const EnqueuedMsgDescr& msg) const {",
    "bool MsgProcessedUptoCollection::already_processed(const EnqueuedMsgDescr& msg) const {",
)


def queue_texts(edit: tuple[str, str, str] | None = None) -> dict[str, str]:
    """The pieces of the node that the proofs over the queues include, with one edit if there is one."""
    texts = {}
    for path in (BLOCK_CPP, BLOCK_H, SHARD_H, BITS_H, QUERY_CPP):
        text = (ROOT / path).read_text()
        if edit and edit[0] == path:
            if text.count(edit[1]) != 1:
                fail(f"one `{edit[1]}` in {path}")
            text = text.replace(edit[1], edit[2])
        texts[path] = text

    def whole(path: str, start: str, stop: str = "\n}\n") -> str:
        text = texts[path]
        if text.count(start) != 1:
            fail(f"one function in {path}: {start}")
        start_at = text.index(start)
        return text[start_at : text.index(stop, start_at) + len(stop)]

    walk = whole(QUERY_CPP, "bool ValidateQuery::check_in_queue() {")
    return {
        "bits.inc": whole(BITS_H, "inline uint64 bits_negate64(uint64 x) {") + whole(BITS_H, "inline uint64 lower_bit64(uint64 x) {"),
        "shard.inc": whole(SHARD_H, "inline bool shard_is_ancestor(ShardId parent, ShardId child) {")
        + whole(SHARD_H, "inline bool shard_contains(ShardId parent, AccountIdPrefix child) {")
        + whole(SHARD_H, "inline bool shard_contains(ShardIdFull parent, const AccountIdPrefixFull& child) {")
        + "".join(whole(SHARD_H, start) for start in SHARDS),
        "before.inc": whole(BLOCK_H, "  bool operator<(const MsgProcessedUpto& other) const& {", "\n  }\n"),
        "processed.inc": "".join(whole(BLOCK_CPP, start) for start in PROCESSED),
        "neighbour.inc": whole(QUERY_CPP, "bool ValidateQuery::check_neighbor_outbound_message("),
        "walk.inc": walk,
    }  # fmt: skip


HAS = ("shards", 'has == (queue_rules::has(size, p, a) == 1) && "which addresses a shard has"')
ABOVE = (
    "shards",
    'above == (queue_rules::above(size, p, part, c) == 1) && "which shard was split into which"',
)
COUNTS = ("one_record", 'r.already_processed(message()) == counts(r) && "what a record counts"')
COVERS = ("one_record", 'r.contains(s) == covers(r, s) && "what a record covers"')
UPDATE = ("update", 'ok == (all && more <= 1) && "which update is taken"')
LEFT_OUT = (
    "compacted",
    '(i >= before.list.n || covered(l, before.list.at[i])) && "what is left covers every record"',
)
SOME = (
    "some_record",
    'l.already_processed(message()) == (l.owner.workchain == letter.next.workchain && tos::shard_contains(l.owner.shard, letter.next.account_id_prefix) && any) && "what a shard has processed"',
)
PASSES = (
    "one_message",
    'taken == (letter.readable && letter.keyed && letter.time == time && ours && right) && "which messages of a queue pass"',
)
BROUGHT = (
    "walk",
    '(!taken || right) && "a block that is accepted brought each message that counts, and no other"',
)
CUT = (
    "after_split",
    '(!meets[i] || covered(l, cut(before.list.at[i], half.shard))) && "the part of each record is covered"',
)
EACH_PART = ("after_split", 'from && "each is the part of a record"')
JOINED = (
    "after_merge",
    '(i >= other.list.n || covered(l, other.list.at[i])) && "the records of the second half are covered"',
)
READ = ("OutputQueueMerger", 'queues.n == kNeighbours && "the queue of every neighbour is read"')
HERE = ("one_message", 'here == (after && !before) && "what this block brought"')
QUEUE_MUTANTS = (
    (SHARD_H, "  td::uint64 x = td::lower_bit64(parent);\n  return !((parent ^ child) & (td::bits_negate64(x) << 1));",
     "  td::uint64 x = td::lower_bit64(parent);\n  return !((parent ^ child) & td::bits_negate64(x));", "shards", HAS),
    (SHARD_H, "return x >= y && !((parent ^ child)", "return !((parent ^ child)", "shards", ABOVE),
    (BLOCK_CPP, "mc_seqno >= other.mc_seqno &&", "", "one_record", COVERS),
    (BLOCK_CPP, "(last_inmsg_lt == other.last_inmsg_lt && !(last_inmsg_hash < other.last_inmsg_hash))",
     "last_inmsg_lt == other.last_inmsg_lt", "one_record", COVERS),
    (BLOCK_CPP, "  if (msg.lt_ == last_inmsg_lt && last_inmsg_hash < msg.hash_) {\n    return false;\n  }\n", "", "one_record", COUNTS),
    (BLOCK_CPP, "  if (!tos::shard_contains(shard, msg.next_prefix_.account_id_prefix)) {\n    return false;\n  }\n", "",
     "one_record", COUNTS),
    (BLOCK_CPP, "msg.same_workchain() && tos::shard_contains(shard", "tos::shard_contains(shard", "one_record", COUNTS),
    (BLOCK_CPP, "return msg.enqueued_lt_ < shard_end_lt;", "return msg.enqueued_lt_ <= shard_end_lt;", "one_record", COUNTS),
    (BLOCK_CPP, "  if (!contains(other)) {\n    LOG(DEBUG)", "  if (false) {\n    LOG(DEBUG)", "update", UPDATE),
    (BLOCK_CPP, "        return found;  // ok = false: update is not simple\n", "", "update", UPDATE),
    (BLOCK_CPP, "j != i && !mark[j] && list[j].contains(list[i])", "j != i && list[j].contains(list[i])", "compacted", LEFT_OUT),
    (BLOCK_CPP, "  if (!tos::shard_contains(owner, msg.next_prefix_)) {\n    return false;\n  }\n", "", "some_record", SOME),
    (BLOCK_CPP, "      list[i].shard = tos::shard_intersection(list[i].shard, new_owner.shard);\n", "", "after_split", EACH_PART),
    (BLOCK_CPP, "    if (tos::shard_intersects(list[i].shard, new_owner.shard)) {",
     "    if (tos::shard_is_ancestor(list[i].shard, new_owner.shard)) {", "after_split", CUT),
    (BLOCK_CPP, "      if (j < i) {\n        list[j] = std::move(list[i]);\n      }\n      j++;\n    }\n  }\n  list.resize(j);\n  owner = new_owner;",
     "      j++;\n    }\n  }\n  list.resize(j);\n  owner = new_owner;", "after_split", CUT),
    (BLOCK_CPP, "  list.insert(list.end(), other.list.begin(), other.list.end());\n", "", "after_merge", JOINED),
    (QUERY_CPP, "    neighbor_queues.emplace_back(descr.top_block_id(), descr.outmsg_root, descr.disabled_);",
     "    if (!descr.disabled_) {\n      neighbor_queues.emplace_back(descr.top_block_id(), descr.outmsg_root, descr.disabled_);\n    }",
     "walk", READ),
    (QUERY_CPP, "  if (enq.lt_ != lt) {", "  if (false) {", "one_message", PASSES),
    (QUERY_CPP, "  if (f0 && !f1) {", "  if (false) {", "one_message", PASSES),
    (QUERY_CPP, "if (deq.msg_env_hash != enq.msg_env_->get_hash().bits()) {", "if (false) {", "one_message", PASSES),
    (QUERY_CPP, "if (tag != block::gen::InMsg::msg_import_fin && tag != block::gen::InMsg::msg_import_tr) {", "if (false) {",
     "one_message", PASSES),
    (QUERY_CPP, "if (in_entry->prefetch_ref()->get_hash() != enq.msg_env_->get_hash()) {", "if (false) {", "one_message", PASSES),
    (QUERY_CPP, "  if (claimed_proc_lt_ && !(claimed_proc_lt_ < lt ||", "  if (false && !(claimed_proc_lt_ < lt ||",
     "one_message", PASSES),
    (QUERY_CPP, "  processed_here = f1 && !f0;", "  processed_here = f1;", "one_message", HERE),
    (QUERY_CPP, "if (imported_messages_count == 0 && claimed_proc_lt_ == 0) {", "if (imported_messages_count == 0) {", "walk", BROUGHT),
    (QUERY_CPP, "if (imported_messages_count == 0 && msg_lt == claimed_proc_lt_ && msg_hash == claimed_proc_hash_) {",
     "if (msg_lt == claimed_proc_lt_ && msg_hash == claimed_proc_hash_) {", "walk", BROUGHT),
    (QUERY_CPP, "if (imported_messages_count == 0 && msg_lt == claimed_proc_lt_ && msg_hash == claimed_proc_hash_) {",
     "if (imported_messages_count == 0) {", "walk", BROUGHT),
    (QUERY_CPP, "    if (unprocessed) {\n      if (imported_messages_count) {", "    if (unprocessed) {\n      if (false) {", "walk", BROUGHT),
    (QUERY_CPP, "    nb_out_msgs.next();\n  }\n  if (imported_messages_count) {", "    nb_out_msgs.next();\n  }\n  if (false) {",
     "walk", BROUGHT),
)  # fmt: skip


def queue_way(harness: str) -> tuple[str, ...]:
    # A shard has up to 64 lengths; there are up to three records or messages, in lists with room for four.
    return ("--bitwuzla", "--unwind", "66" if harness == "shards" else "7")


def queue(broken: bool) -> None:
    with tempfile.TemporaryDirectory() as tmp:

        def write(edit: tuple[str, str, str] | None = None) -> None:
            for name, text in queue_texts(edit).items():
                (Path(tmp) / name).write_text(text)

        def source_of(harness: str) -> Source:
            return WALK if harness == "walk" else QUEUE

        def run_one(harness: str, *options: str) -> tuple[int, str]:
            return source_of(harness).esbmc(harness, Path(tmp), *queue_way(harness), *options)

        def caught(harness: str, expected: tuple[str, str], *options: str) -> None:
            # An error can break several assertions, and the solver may find another one first. A verdict on each
            # of them takes longer, so it is asked for only then.
            for every in ((), ("--multi-property",)):
                code, output = run_one(harness, *options, *every)
                if refuted(code, output, source_of(harness), expected):
                    return
            fail(f"queue: {harness} fails at {expected}", output)

        write()
        harnesses = (*QUEUE.harnesses(), *WALK.harnesses())
        if not broken:
            for harness in harnesses:
                code, output = run_one(harness)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"queue: {harness}", output)
            print(f"bounded: {len(harnesses)} proofs over the messages between shards")
            return
        for harness in harnesses:
            head = "walk" if harness == "walk" else "hard_case"
            what = (
                "!(taken && waiting == kMost && queue[1].brought && !queue[2].after)"
                if harness == "walk"
                else '!"reached"'
            )
            caught(harness, (head, what), "-D", "REACHABLE")
        for path, old, new, harness, expected in QUEUE_MUTANTS:
            write((path, old, new))
            caught(harness, expected)


# How a state is written into cells: labels, amounts, and the text that a cell is hashed as.
DICT_CPP = "crypto/vm/dict.cpp"
CELL_CPP = "crypto/vm/cells/DataCell.cpp"
WRITTEN = Source("written.cpp", ROOT, CELL_CPP, ((),), 3)


def written_texts(edit: tuple[str, str, str] | None = None) -> dict[str, str]:
    """The pieces of the node that write a state, with one edit if there is one."""
    texts = {}
    for path in (DICT_CPP, PARSE_CPP, CELL_CPP):
        text = (ROOT / path).read_text()
        if edit and edit[0] == path:
            if text.count(edit[1]) != 1:
                fail(f"one `{edit[1]}` in {path}")
            text = text.replace(edit[1], edit[2])
        texts[path] = text

    def piece(path: str, start: str, stop: str) -> str:
        text = texts[path]
        if text.count(start) != 1:
            fail(f"one start in {path}: {start.strip()}")
        start_at = text.index(start)
        return text[start_at : text.index(stop, start_at) + len(stop)]

    return {
        "label.inc": piece(DICT_CPP, "void append_dict_label_same(CellBuilder& cb, bool same, int len, int max_len) {", "\n}\n")
        + piece(DICT_CPP, "void append_dict_label(CellBuilder& cb, td::ConstBitPtr label, int len, int max_len) {", "\n}\n"),
        "amount.inc": piece(PARSE_CPP, "bool VarUInteger::store_integer_value(", "\n}\n"),
        "hashed.inc": piece(CELL_CPP, "    auto add_byte_to_hash = [&](char byte) {", "    hasher.extract(hash_[level].as_slice());\n"),
    }  # fmt: skip


BY_ONES = (
    "a_label",
    'wrote(w, 0, 0, 1) && wrote(w, 1, ((u128{1} << label.len) - 1) << 1, label.len + 1) && "the length in ones"',
)
BY_NUMBER = (
    "a_label",
    'wrote(w, 0, 2, 2) && wrote(w, 1, label.len, width) && "the length as a number"',
)
BY_BIT = (
    "a_label",
    'w.count == 2 && wrote(w, 0, 6 + label.bit, 3) && wrote(w, 1, label.len, width) && w.label < 0 && "one bit and how many of it"',
)
BYTES_OF_AMOUNT = (
    "an_amount",
    '(!taken || (cb.w.count == 2 && wrote(cb.w, 0, bytes, type.ln) && wrote(cb.w, 1, n, 8 * bytes))) && "the length in bytes, and the bytes"',
)
FIRST_BYTE = (
    "a_text",
    'byte(0) == encoding_rules::first(c.refs_cnt_, c.is_special_) && "the first byte"',
)
SECOND = ("a_text", 'byte(1) == encoding_rules::second(c.bit_length_) && "the second byte"')
FILLED = ("a_text", 'byte(at) == ((kept << 1 | 1) << (7 - over)) && "the last bits are filled up"')
DEPTH = (
    "a_text",
    'byte(at + 2 * i) == c.refs_[i].depth >> 8 && byte(at + 2 * i + 1) == (c.refs_[i].depth & 255) && "how deep the cells in it are"',
)
HASHES = (
    "a_text",
    'h.what == i && h.from == 0 && h.size == kHash && h.to == at + 2 * c.refs_cnt_ + kHash * i && "the hashes of the cells in it"',
)
WRITTEN_MUTANTS = (
    (DICT_CPP, "if (len > 1 && k < 2 * len - 1) {", "if (len > 1 && k <= 2 * len - 1) {", "a_label", BY_ONES),
    (DICT_CPP, "if (len > 1 && k < 2 * len - 1) {", "if (len > 2 && k < 2 * len - 1) {", "a_label", BY_BIT),
    (DICT_CPP, "cb.store_long(6 + same, 3)", "cb.store_long(6 + !same, 3)", "a_label", BY_BIT),
    (DICT_CPP, "  if (k < len) {\n    cb.store_long(2, 2)", "  if (k <= len) {\n    cb.store_long(2, 2)", "a_label", BY_ONES),
    (DICT_CPP, "return append_dict_label_same(cb, *label, len, max_len);", "return append_dict_label_same(cb, *label, len, len);",
     "a_label", BY_BIT),
    (PARSE_CPP, "cb.store_long_bool((k + 7) >> 3, ln) && cb.store_int256_bool(value, (k + 7) & -8, false);",
     "cb.store_long_bool((k + 8) >> 3, ln) && cb.store_int256_bool(value, (k + 8) & -8, false);", "an_amount", BYTES_OF_AMOUNT),
    (PARSE_CPP, "cb.store_long_bool((k + 7) >> 3, ln) && cb.store_int256_bool(value, (k + 7) & -8, false);",
     "cb.store_long_bool((k + 7) >> 3, ln == 4 ? 4 : 3) && cb.store_int256_bool(value, (k + 7) & -8, false);", "an_amount", BYTES_OF_AMOUNT),
    (CELL_CPP, "refs_cnt_ + (is_special_ << 3)", "refs_cnt_ + (is_special_ << 4)", "a_text", FIRST_BYTE),
    (CELL_CPP, "((bit_length_ & 7) != 0)", "((bit_length_ & 3) != 0)", "a_text", SECOND),
    (CELL_CPP, "        last_byte |= 1;", "        last_byte |= 0;", "a_text", FILLED),
    (CELL_CPP, "      add_byte_to_hash((depth >> 8) & 255);\n", "      add_byte_to_hash(0);\n", "a_text", DEPTH),
    (CELL_CPP, "add_slice_to_hash(refs_[i]->get_hash(child_level).as_slice());",
     "add_slice_to_hash(refs_[0]->get_hash(child_level).as_slice());", "a_text", HASHES),
)  # fmt: skip


def written_way(harness: str) -> tuple[str, ...]:
    # The longest loops are over the 128 bytes of a cell, whose text one of the solvers cannot take.
    return (*(() if harness == "a_text" else ("--bitwuzla",)), "--unwind", "130")


def written(broken: bool) -> None:
    with tempfile.TemporaryDirectory() as tmp:

        def write(edit: tuple[str, str, str] | None = None) -> None:
            for name, text in written_texts(edit).items():
                (Path(tmp) / name).write_text(text)

        def run_one(harness: str, *options: str) -> tuple[int, str]:
            return WRITTEN.esbmc(harness, Path(tmp), *written_way(harness), *options)

        write()
        if not broken:
            for harness in WRITTEN.harnesses():
                code, output = run_one(harness)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"written: {harness}", output)
            print("bounded: 3 proofs over how a state is written")
            return
        for harness in WRITTEN.harnesses():
            code, output = run_one(harness, "-D", "REACHABLE", "--multi-property")
            if not refuted(code, output, WRITTEN, ("hard_case", '!now && "reached"')):
                fail(f"written: {harness} reaches its end", output)
        for path, old, new, harness, expected in WRITTEN_MUTANTS:
            write((path, old, new))
            code, output = run_one(harness, "--multi-property")
            if not refuted(code, output, WRITTEN, expected):
                fail(f"written: {harness} refutes `{new}`", output)


KEPT = ("deleted", "uninit", "froze", "was_frozen", "active")
STANDING = ("leaves", "acc.status == static_cast<int>(told)")
TOLD = ("leaves", "holds(status.id, 0, kNumber, kTold[static_cast<int>(told)], 2)")
KEPT_MUTANTS = (
    ("state", "acc_status == Account::acc_uninit && !was_activated && balance.is_zero()", "false", "uninit", TOLD),
    ("state", "  if (acc_status == Account::acc_deleted && !balance.is_zero()) {\n    acc_status = Account::acc_uninit;\n  }\n", "",
     "deleted", TOLD),
    ("state", "acc_status == Account::acc_deleted && !balance.is_zero()", "acc_status == Account::acc_deleted", "deleted", TOLD),
    ("state", "cfg.global_version >= 13", "cfg.global_version >= 14", "was_frozen", TOLD),
    ("state", "    if (was_frozen) {", "    if (!was_frozen) {", "froze",
     ("holds_state", "holds(c, at + 2, kRef, before.new_code.id, 1)")),
    ("state", "cb2.store_maybe_ref(new_code) && cb2.store_maybe_ref(new_data)",
     "cb2.store_maybe_ref(new_data) && cb2.store_maybe_ref(new_code)", "froze",
     ("holds_state", "holds(c, at + 2, kRef, before.new_code.id, 1)")),
    ("state", "cb.store_long_bool(ticktock | 4, 3)", "cb.store_long_bool(ticktock, 3)", "active",
     ("holds_state", "holds(c, at + 1, kNumber, flags ? 4 + flags : 0, flags ? 3 : 1)")),
    ("state", "cb.store_long_bool(fixed_prefix_length + 96, 7)", "cb.store_long_bool(fixed_prefix_length + 32, 7)", "active",
     ("holds_state", "holds(c, at, kNumber, prefix ? (one << 6) + 32 + prefix : (one << 1), (prefix ? 6 : 1) + one)")),
    ("state", "store_long_bool(end_lt, 64)", "store_long_bool(start_lt, 64)", "active",
     ("leaves", "holds(storage, 0, kNumber, static_cast<long long>(before.end_lt), 64)")),
    ("state", "si_pos = cb.size_ext() + 1;", "si_pos = cb.size_ext();", "active",
     ("leaves", "!active || state.skipped == 64 + width(value, 4) + 1 + 1 + ((before.balance.extra != 0) << 16)")),
    ("state", "cb.store_long_bool(last_paid, 32)", "cb.store_long_bool(account.last_paid, 32)", "uninit",
     ("leaves", "holds(total, at++, kNumber, before.last_paid, 32)")),
    ("state", "td::sgn(due_payment) != 0", "td::sgn(due_payment) != 0 && acc_status == Account::acc_active", "was_frozen",
     ("leaves", "holds(total, at++, kNumber, owes, 1)")),
    ("state", "cfg.disable_anycast ? my_addr : account.my_addr", "account.my_addr", "uninit",
     ("leaves", "holds(total, at++, kAddress, 2, 267)")),
    ("commit", "acc_status == Account::acc_deleted ? Account::acc_nonexist : acc_status", "acc_status", "deleted", STANDING),
    ("commit", "  if (was_frozen) {\n    acc.state_hash = frozen_hash;\n  }\n", "", "froze",
     ("leaves", "acc.state_hash == (active || told == 2 ? hash : acc.addr)")),
    ("commit", "acc.due_payment = std::move(due_payment);", "", "deleted",
     ("leaves", "acc.due_payment.there == before.due_payment.there && acc.due_payment.n == debt")),
    ("commit", "acc.last_trans_end_lt_ = end_lt;", "acc.last_trans_end_lt_ = start_lt;", "active",
     ("leaves", "acc.last_trans_lt_ == before.start_lt && acc.last_trans_end_lt_ == before.end_lt")),
    ("commit", "    acc.tock = new_tock;\n", "", "active",
     ("leaves", "acc.tick == (active && before.new_tick) && acc.tock == (active && before.new_tock)")),
    ("commit", "    FAIL_UNLESS(acc.forget_addr_rewrite_length());\n", "    return {};\n", "active", ("leaves", "t.commit(acc).id == kRoot")),
    ("commit", "acc.storage_dict_hash = new_storage_dict_hash;", "", "active",
     ("leaves", "acc.storage_dict_hash.there == t.new_storage_dict_hash.there")),
    ("commit", "acc.storage_used = new_storage_used;", "acc.storage_used.cells = new_storage_used.cells;", "active",
     ("leaves", "acc.storage_used.cells == t.new_storage_used.cells && acc.storage_used.bits == t.new_storage_used.bits")),
    ("commit", "acc.my_addr = std::move(my_addr);", "", "was_frozen", ("leaves", "acc.my_addr.cell == (told >= 2 ? 2 : 1)")),
    ("commit", "      acc.account_storage_stat = std::move(new_account_storage_stat);\n", "", "active",
     ("leaves", "acc.account_storage_stat.there == (had_count || counted_anew)")),
    ("state", "    new_inner_state = std::move(cs_ref);", "    new_inner_state = std::move(cs_ref);\n    FAIL_UNLESS(new_storage.unique_write().skip_ext(si_pos));",
     "active", ("append_cellslice_bool", "s.skipped == 0")),
    ("account", "    state_hash = addr;\n", "", "uninit",
     ("leaves", "acc.state_hash == (active || told == 2 ? hash : acc.addr)")),
    ("commit", "acc.push_transaction(root, start_lt);", "acc.push_transaction(root, end_lt);", "active",
     ("leaves", "acc.pushed_lt == before.start_lt")),
    ("account", "  fixed_prefix_length = 0;\n", "", "uninit",
     ("leaves", "acc.fixed_prefix_length == (active ? before.new_fixed_prefix_length : 0)")),
    ("commit", "acc.storage_dict_hash = new_storage_dict_hash;", "if (new_storage_dict_hash) acc.storage_dict_hash = new_storage_dict_hash;", "froze",
     ("leaves", "acc.storage_dict_hash.there == t.new_storage_dict_hash.there")),
    ("state", "  if (si_pos) {", "  if (true) {", "was_frozen",
     ("leaves", "state.kind == (left == 3 ? kStorage : kNone)")),
    ("commit", "acc.inner_state = std::move(new_inner_state);", "if (acc.status == Account::acc_active) acc.inner_state = std::move(new_inner_state);", "froze",
     ("leaves", "acc.inner_state.kind == state.kind")),
    ("commit", "acc.storage_used = new_storage_used;", "if (acc.status != Account::acc_nonexist) acc.storage_used = new_storage_used;", "deleted",
     ("leaves", "acc.storage_used.cells == 0 && acc.storage_used.bits == 0")),
    ("commit", "acc.storage = new_storage;", "if (acc.status != Account::acc_nonexist) acc.storage = new_storage;", "deleted",
     ("leaves", "acc.storage.kind == kNone")),
    ("commit", "acc.storage_dict_hash = new_storage_dict_hash;", "if (acc.status != Account::acc_nonexist) acc.storage_dict_hash = new_storage_dict_hash;", "deleted",
     ("leaves", "!acc.storage_dict_hash")),
    ("account", "    forget_addr_rewrite_length();\n", "    if (status == acc_uninit) forget_addr_rewrite_length();\n", "deleted",
     ("leaves", "acc.my_addr.cell == 1")),
    ("commit", "acc.balance = std::move(balance);", "if (!balance.is_zero()) acc.balance = std::move(balance);", "active",
     ("leaves", "acc.balance.tomis.n == value && acc.balance.extra == before.balance.extra")),
    ("commit", "acc.code = std::move(new_code);", "if (new_code.not_null()) acc.code = std::move(new_code);", "active",
     ("leaves", "acc.code.id == (active ? before.new_code.id : 0) && acc.data.id == (active ? before.new_data.id : 0) && acc.library.id == (active ? before.new_library.id : 0)")),
    ("commit", "acc.data = std::move(new_data);", "if (new_data.not_null()) acc.data = std::move(new_data);", "active",
     ("leaves", "acc.code.id == (active ? before.new_code.id : 0) && acc.data.id == (active ? before.new_data.id : 0) && acc.library.id == (active ? before.new_library.id : 0)")),
    ("commit", "acc.library = std::move(new_library);", "if (new_library.not_null()) acc.library = std::move(new_library);", "active",
     ("leaves", "acc.code.id == (active ? before.new_code.id : 0) && acc.data.id == (active ? before.new_data.id : 0) && acc.library.id == (active ? before.new_library.id : 0)")),
    ("commit", "acc.status = (", "if (acc.status == Account::acc_active) acc.state_hash = {};\n  acc.status = (", "active",
     ("leaves", "acc.state_hash == (active || told == 2 ? hash : acc.addr)")),
    ("state", "load_cell_slice_ref(storage)", "load_cell_slice_ref(account.total_state)", "active",
     ("leaves", "left != 3 || state.cell == storage")),
    ("commit", "  if (was_frozen) {", "  if (true) {", "active",
     ("leaves", "acc.state_hash == (active || told == 2 ? hash : acc.addr)")),
    ("account", "v = 1;", "v = 0;", "was_frozen", TOLD),
)  # fmt: skip


def kept(broken: bool) -> None:
    node = "crypto/block/transaction.cpp"
    state = function(node, "bool Transaction::compute_state(")
    frozen = between(node, "      if (verbosity >= 3 * 1) {  // !!!DEBUG!!!\n        FLOG(INFO) {\n          sb << \"freezing state",
                     "    }\n    new_code.clear();\n    new_data.clear();")  # fmt: skip
    count = between(node, "  td::Ref<vm::CellSlice> old_storage_for_stat = account.storage;",
                    "  FAIL_UNLESS(cb.store_long_bool(1, 1)                                                      // account$1")  # fmt: skip
    log = between(node, "  if (verbosity > 2) {\n    FLOG(INFO) {\n      sb << \"new account state: \";",
                  "  return true;\n}\n\n/**\n * Serializes the transaction object using")  # fmt: skip
    if any(state.count(part) != 1 for part in (frozen, count, log)):
        fail("one count and two logs in what is written of an account")
    parts = {
        "state": state.replace(frozen, "")
        .replace(count, "  count_storage();\n")
        .replace(log, "")
        .replace("bool Transaction::", "bool "),
        "commit": function(node, "Ref<vm::Cell> Transaction::commit(").replace(
            "Ref<vm::Cell> Transaction::", "Cell "
        ),
        "account": "".join(
            function(node, f"bool Account::{name}(").replace("bool Account::", "bool ")
            for name in ("forget_addr_rewrite_length", "deactivate", "store_acc_status")
        ),
    }
    source = Source("kept.cpp", ROOT / "crypto", node, ((),), len(KEPT))
    if set(source.harnesses()) != set(KEPT):
        fail("every proof in kept.cpp runs")
    with tempfile.TemporaryDirectory() as tmp:

        def run_one(harness: str) -> tuple[int, str]:
            return source.esbmc(harness, Path(tmp), "--bitwuzla", "--unwind", "17")

        def write() -> None:
            for name, text in parts.items():
                (Path(tmp) / f"{name}.inc").write_text(text)

        write()
        if not broken:
            for harness in KEPT:
                code, output = run_one(harness)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"kept: {harness}", output)
            print(
                f"bounded: {len(KEPT)} proofs over what is kept of an account in block/transaction.cpp"
            )
            return
        for name, old, new, harness, expected in KEPT_MUTANTS:
            replace_once(Path(tmp) / f"{name}.inc", old, new)
            code, output = run_one(harness)
            if not refuted(code, output, source, expected):
                fail(f"kept: {harness} refutes `{new or old}`", output)
            write()


PRICES_MUTANTS = (
    ("prices", ".add(td::uint128(0xffffu))", "", "message_price", PRICE),
    ("prices", "td::uint128(cell_price).mult(cells)", "td::uint128(cell_price).mult(bits)", "message_price", PRICE),
    ("prices", "mult(first_frac).shr(16)", "mult(first_frac).shr(15)", "first_part", FIRST),
    ("prices", "gas_used <= flat_gas_limit", "gas_used < flat_gas_limit + 2", "gas_price", GAS_PRICE),
    ("uint128", "mult(uint64 other) const {\n    return uint128(value() * other);",
     "mult(uint64 other) const {\n    return uint128(ValueT(static_cast<uint64>(value() * other)));", "message_price", PRICE),
)  # fmt: skip


def prices(broken: bool) -> None:
    node = "crypto/block/transaction.cpp"
    parts = {
        "prices": function(node, "td::uint64 MsgPrices::compute_fwd_fees(")
        + function(node, "td::uint64 MsgPrices::get_first_part(")
        + function(node, "td::RefInt256 ComputePhaseConfig::compute_gas_price("),
        "uint128": between(
            "tdutils/td/utils/uint128.h",
            "class uint128_intrinsic {",
            "#endif\n\n#if TD_HAVE_INT128",
        ),
    }
    source = Source("prices.cpp", ROOT / "crypto", node, ((),), 3)
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in parts.items():
            (Path(tmp) / f"{name}.inc").write_text(text)
        if not broken:
            for harness in source.harnesses():
                code, output = source.esbmc(harness, Path(tmp))
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"prices: {harness}", output)
            print("bounded: 3 proofs over the prices in block/transaction.cpp")
            return
        for name, old, new, harness, expected in PRICES_MUTANTS:
            replace_once(Path(tmp) / f"{name}.inc", old, new)
            code, output = source.esbmc(harness, Path(tmp))
            if not refuted(code, output, source, expected):
                fail(f"prices: {harness} refutes `{new or old}`", output)
            (Path(tmp) / f"{name}.inc").write_text(parts[name])


# Each proof in integers, and with real widths; those take fewer prices.
RENT = (
    ("any_time", "--ir"),
    ("every_period", "--ir"),
    ("any_width", "--bitwuzla"),
    ("every_period", "--bitwuzla", "-D", "PRICES=3"),
)
AMOUNT = ("one_period", "total.n == before + static_cast<Wide>(rule)")
SECONDS = ("every_period", "parts.seconds[i] == (owes ? seconds : 0)")
ROUNDED = ("every_period", "fee.value.n == static_cast<Wide>(rent_rules::round_up(total))")
RENT_MUTANTS = (
    ("partial", "c.mul_short(prices.mc_cell_price)", "c.mul_short(prices.cell_price)", "any_time", AMOUNT),
    ("partial", "b.mul_short(prices.bit_price)", "b.mul_short(prices.cell_price)", "any_time", AMOUNT),
    ("partial", "b.mul_short(delta)", "b.mul_short(delta + 1)", "any_time", AMOUNT),
    ("partial", "  payment += b;", "  payment = b;", "any_time", AMOUNT),
    ("partial", "  payment += b;", "  if (!prices.valid_since) {\n    payment += b;\n  }", "any_time", AMOUNT),
    ("partial", "(long long)storage_used.bits", "(unsigned)storage_used.bits", "any_width", AMOUNT, "--bitwuzla"),
    ("partial", "  payment += b;", "  payment.n = static_cast<td::uint64>(payment.n) + b.n;", "any_width", AMOUNT, "--bitwuzla"),
    ("sum", "|| !last_paid", "", "every_period", SECONDS),
    ("sum", "|| is_special", "", "every_period", SECONDS),
    ("account", "last_paid, is_special,", "last_paid, false,", "every_period", SECONDS),
    ("sum", "valid_since > last_paid", "valid_since > now", "every_period", SECONDS),
    ("sum", "if (i) {\n    --i;\n  }", "", "every_period", SECONDS),
    ("sum", "std::max(last_paid, pricing[0].valid_since)", "last_paid", "every_period", SECONDS),
    ("sum", "std::min(now, pricing[i + 1].valid_since)", "pricing[i + 1].valid_since", "every_period", SECONDS),
    ("sum", "    upto = valid_until;\n", "", "every_period", SECONDS),
    ("sum", "if (upto < valid_until) {", "if (upto < valid_until && pricing[i].bit_price) {", "every_period", SECONDS),
    ("sum", "if (upto < valid_until) {",
     "if (upto < valid_until && !(i + 1 < n && pricing[i].bit_price == pricing[i + 1].bit_price)) {",
     "every_period", SECONDS),
    ("sum", "rshift(total, 16, 1)", "rshift(total, 16, -1)", "every_period", ROUNDED),
    ("sum", "  return td::rshift(", "  if (total.value.n >= (Wide{1} << 68)) {\n    return td::zero_refint();\n  }\n  return td::rshift(",
     "every_period", ROUNDED),
)  # fmt: skip


def rent(broken: bool) -> None:
    node = "crypto/block/transaction.cpp"
    parts = {
        "partial": function(node, "static bool add_partial_storage_payment("),
        "sum": function(node, "td::RefInt256 StoragePrices::compute_storage_fees("),
        "account": function(node, "td::RefInt256 Account::compute_storage_fees("),
    }
    source = Source("rent.cpp", ROOT / "crypto", node, ((),), 3)
    if set(source.harnesses()) != {harness for harness, *_ in RENT}:
        fail("every proof in rent.cpp runs")
    with tempfile.TemporaryDirectory() as tmp:

        def prove(harness: str, *options: str) -> tuple[int, str]:
            # Eight prices, and one round to see that there is no ninth.
            return source.esbmc(harness, Path(tmp), "--unwind", "9", *options)

        for name, text in parts.items():
            (Path(tmp) / f"{name}.inc").write_text(text)
        if not broken:
            for harness, *options in RENT:
                code, output = prove(harness, *options)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"rent: {harness} {options}", output)
            print(f"bounded: {len(RENT)} proofs over the rent in block/transaction.cpp")
            return
        for harness, *options in RENT:
            code, output = prove(harness, *options, "-D", "REACHABLE")
            where = "every_period" if harness == "every_period" else "one_period"
            if not refuted(code, output, source, (where, "!hard_case")):
                fail(f"rent: {harness} reaches the hard case", output)
        for name, old, new, harness, expected, *options in RENT_MUTANTS:
            replace_once(Path(tmp) / f"{name}.inc", old, new)
            code, output = prove(harness, *(options or ["--ir"]))
            if not refuted(code, output, source, expected):
                fail(f"rent: {harness} refutes `{new or old}`", output)
            (Path(tmp) / f"{name}.inc").write_text(parts[name])


STORAGE_MUTANTS = (
    ("return add_used_storage(*cs_ref, kill_dup, skip_count_root);",
     "return add_used_storage(*cs_ref, kill_dup, 0);"),
    ("std::move(cs_ref.unique_write()), kill_dup, skip_count_root",
     "std::move(cs_ref.unique_write()), kill_dup, 0"),
    ("cs.prefetch_ref(i)", "cs.prefetch_ref(0)"),
    ("add_used_storage(cs.fetch_ref(), kill_dup)", "add_used_storage(cs.fetch_ref(), false)"),
    ("if (!ins.second)", "if (ins.second)"),
    ("seen[cell->get_hash()] = res;", "seen[cell->get_hash()] = CellInfo{};"),
    ("if (cells > limit_cells)", "if (cells >= limit_cells)"),
    ("bits += cs.size();", "bits += 1;"),
    ("CellTraits::SpecialType::MerkleUpdate", "CellTraits::SpecialType::MerkleProof"),
)  # fmt: skip


def storage_source() -> str:
    def part(file: str, start: str, stop: str) -> str:
        text = (ROOT / "crypto/vm" / file).read_text()
        if text.count(start) != 1 or text.count(stop) != 1 or text.index(start) >= text.index(stop):
            fail(f"storage boundaries in {file}")
        return text[text.index(start) : text.index(stop)]

    header = part("boc.h", "struct CellStorageStat {", "struct VmStorageStat {")
    prefix = "td::Result<CellStorageStat::CellInfo> CellStorageStat::add_used_storage("
    return header + part("boc.cpp", prefix + "Ref<vm::CellSlice>", prefix + "td::Span")


def storage_levels(source: str) -> str:
    """Give the recursive calls distinct names. Depth three must be unreachable."""
    name = "add_used_storage"
    prefix = "td::Result<CellStorageStat::CellInfo> CellStorageStat::" + name
    header, root, const, move, cell = source.split(prefix)
    decls = [line for line in header.splitlines() if name in line]
    if len(decls) != 5 or "CellSlice&&" not in decls[2] or "Ref<vm::Cell>" not in decls[3]:
        fail("storage overloads")
    extra = "".join(line.replace(name, f"level{i}") + "\n" for i in (1, 2) for line in decls[2:4])
    extra += '  td::Result<CellInfo> level3(Ref<Cell>, bool) { assert(false); return td::Status::Error("depth"); }\n'
    roots = prefix + root + prefix + const + prefix + move
    pair = prefix + move + prefix + cell
    child = name + "(cs."
    if roots.count(child) != 2 or pair.count(child) != 1 or pair.count(name) != 4:
        fail("storage call sites")
    result = header.replace(decls[0], extra + decls[0]) + roots.replace(child, "level1(cs.")
    for i in (1, 2):
        result += pair.replace(child, f"level{i + 1}(cs.").replace(name, f"level{i}")
    return result


def storage(broken: bool) -> None:
    source = Source("storage.cpp", ROOT / "crypto", "vm/boc.cpp", ((),), 1)
    if source.harnesses() != ["storage"]:
        fail("expected storage harness")
    original = storage_source()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "stat.inc"
        if not broken:
            # Also execute the unmodified recursive code with a native compiler.
            path.write_text(original)
            driver = FORMAL / "esbmc/storage-cases.cpp"
            binary = Path(tmp) / "cases"
            code, output = run(
                "c++",
                "-std=c++20",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                tmp,
                str(driver),
                "-o",
                str(binary),
            )
            if code != 0:
                fail("compile storage cases", output)
            code, output = run(str(binary))
            if code != 0:
                fail("recursive storage cases", output)
            print("storage: 32,400 recursive cases passed")
        for old, new in STORAGE_MUTANTS if broken else (("", ""),):
            text = original
            if broken:
                # The two slice implementations share the same accounting lines.
                count = (
                    2
                    if old
                    in (
                        "if (cells > limit_cells)",
                        "bits += cs.size();",
                        "CellTraits::SpecialType::MerkleUpdate",
                    )
                    else 1
                )
                if text.count(old) != count:
                    fail(f"ambiguous storage mutation {old}")
                text = text.replace(old, new)
            path.write_text(storage_levels(text))
            code, output = source.esbmc("storage", Path(tmp), "--unwind", "3")
            if broken:
                if (
                    code == 0
                    or "VERIFICATION FAILED" not in output
                    or not re.search(
                        r"Violated property:\s+file [^\n]*storage\.cpp [^\n]*function storage\s+assertion ",
                        output,
                    )
                ):
                    fail(f"storage assertions must refute {old} -> {new}", output)
                print(f"storage: refuted {old!r} -> {new!r}")
            elif code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail("production storage", output)
    if not broken:
        print("bounded: 1 proof over shared send storage in vm/boc.cpp")


def bounded() -> None:
    storage(False)
    entry(False)
    trials(False)
    builder(False)
    word(False)
    completion(False)
    publication(False)
    receiving(False)
    returned(False)
    kept(False)
    pool(False)
    block(False)
    queue(False)
    written(False)
    prices(False)
    rent(False)
    for source in (QUORUM, SETTLEMENT, ADAPTER):
        for options in source.paths:
            for harness in source.harnesses():
                code, output = source.esbmc(harness, source.root, *options)
                if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                    fail(f"{harness} {' '.join(options)}", output)
        print(f"bounded: {len(source.harnesses()) * len(source.paths)} proofs over {source.header}")


# One line of a header, what it becomes, and the proof that must then fail.
QUORUM_MUTANTS = (
    ("(t * 2 + 2) / 3", "(t * 2) / 3", "threshold_is_least_two_thirds", PATHS[0]),
    ("((total_weight % 3) * 2 + 2) / 3", "((total_weight % 3) * 2) / 3", "threshold_is_least_two_thirds", PATHS[1]),
    ("return lhs >= rhs;", "return lhs > rhs;", "has_quorum_meets_threshold", PATHS[0]),
    ("static_cast<__uint128_t>(signed_weight) * 3", "signed_weight * 3", "has_quorum_meets_threshold", PATHS[0]),
    ("if (w > kMaxTotalValidatorWeight - acc)", "if (acc + w > kMaxTotalValidatorWeight)",
     "weights_add_exactly_or_not_at_all", PATHS[0]),
)  # fmt: skip
SETTLEMENT_MUTANTS = tuple(
    (old, new, proof, SETTLEMENT.paths[0])
    for old, new, proof in (
        # A fee rounded down, or charged for bits as cells.
        ("checked_add(price, 0xffff, rounded)", "checked_add(price, 0, rounded)", "forward_fee_is_the_rule"),
        ("wide_mul(p.bit, bits), wide_mul(p.cell, cells)", "wide_mul(p.bit, cells), wide_mul(p.cell, bits)",
         "forward_fee_is_the_rule"),
        # The value alone limits the reader, or a cell that costs nothing is divided by.
        ("r.pay_fees || r.balance < r.value ?", "r.pay_fees ?", "allowance_is_the_rule"),
        ("each == 0 || funds >=", "funds >", "allowance_is_the_rule"),
        ("static_cast<std::uint64_t>(funds) / each", "static_cast<std::uint32_t>(funds) / each", "allowance_is_the_rule"),
        ("return (p.cell >> 16) / 4;", "return p.cell >> 16;", "allowance_is_the_rule"),
        # Who pays the fee, and an account that just reaches.
        ("r.pay_fees ? fee : 0", "r.pay_fees ? 0 : fee", "ending_is_the_rule"),
        ("r.balance < debit", "r.balance <= debit", "ending_is_the_rule"),
        # A reader that has stopped goes on, or a sent message leaves no fine behind.
        ("if (allowed < cells) {", "if (allowed + 1 < cells) {", "settle_joins_the_pieces"),
        ("debit, net, mine, rest, fine}", "debit, net, mine, rest, 0}", "ending_is_the_rule"),
        # A limit on one message that is not looked at, or that a message may not reach.
        (" || l.depth < seen.depth;", ";", "reading_ends_by_the_rule"),
        ("l.bits < seen.bits", "l.bits <= seen.bits", "reading_ends_by_the_rule"),
        # The root is not counted, or only this message is.
        ("checked_add(e.cells, 1, done.cells)", "checked_add(e.cells, 0, done.cells)", "packing_ends_by_the_rule"),
        ("l.all_bits < all_bits", "l.all_bits < done.bits", "packing_ends_by_the_rule"),
        # No fine for an ignored refusal, a refusal that is not ignored, or a fee booked in part.
        ("checked_sub(book.balance, e.fine, after.balance)",
         "checked_sub(book.balance, ignore_errors ? 0 : e.fine, after.balance)", "finishing_is_the_rule"),
        ("return code != Code::sent && ignore_errors ?", "return ignore_errors ?", "finishing_is_the_rule"),
        ("checked_add(book.forwarding, fee,", "checked_add(book.forwarding, e.rest,", "finishing_is_the_rule"),
        ("checked_add(book.reserve, e.fine,", "checked_add(book.reserve, 0,", "finishing_is_the_rule"),
        # An amount that does not fit is booked.
        ("bool fits = e.fits;", "bool fits = e.fits && e.packed;", "finishing_is_the_rule"),
        ("bool fits = e.fits;", "bool fits = true;", "an_open_end_is_not_finished"),
        # An overflow that is forgotten, or a book that is changed in part.
        ("done.fits = e.fits && ", "done.fits = ", "nothing_wraps_unseen"),
        ("cells_fit && bits_fit;", "cells_fit;", "nothing_wraps_unseen"),
        ("&& checked_add(book.cells, done.cells, all_cells);", "&& (checked_add(book.cells, done.cells, all_cells) || true);",
         "nothing_wraps_unseen"),
        ("if (done.fits && (l.all_cells", "if ((l.all_cells", "nothing_wraps_unseen"),
        ("  if (fits) {\n    out = after;\n  }\n", "  out = after;\n", "nothing_wraps_unseen"),
    )
)  # fmt: skip


ADAPTER_MUTANTS = (
    ("stat.cells, stat.bits", "stat.bits, stat.cells", "native_fields", ()),
    ("convert(*account.tomis)", "convert(*message.tomis)", "native_fields", ()),
    ("c.from_mc || c.to_mc", "c.from_mc && c.to_mc", "plain_send_domain", ()),
    ("balance.value, value.value", "value.value, value.value", "plain_send_domain", ()),
    ("c.mode & ~3U", "c.mode & ~19U", "plain_send_domain", ()),
    ("!n.unsigned_fits_bits(128) || ", "", "unsigned_conversion", ()),
    ("result << 8", "result << 7", "unsigned_conversion", ()),
)


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    if text.count(old) != 1:
        fail(f"a mutant's line occurs once in {path.name}: {old}")
    path.write_text(text.replace(old, new))


def state_mutants() -> None:
    block(True)
    queue(True)
    written(True)
    count = len(BLOCK_MUTANTS) + len(COUNTED_MUTANTS) + len(QUEUE_MUTANTS) + len(WRITTEN_MUTANTS)
    print(f"mutants of a state: {count} refused")


def transaction_mutants() -> None:
    storage(True)
    entry(True)
    trials(True)
    builder(True)
    word(True)
    completion(True)
    publication(True)
    receiving(True)
    returned(True)
    kept(True)
    pool(True)
    prices(True)
    rent(True)
    headers = (
        (QUORUM, QUORUM_MUTANTS),
        (SETTLEMENT, SETTLEMENT_MUTANTS),
        (ADAPTER, ADAPTER_MUTANTS),
    )
    for source, broken in headers:
        for old, new, harness, options in broken:
            header = BUILD / "mutant" / source.header
            header.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source.root / source.header, header)
            if source == ADAPTER:
                shutil.copyfile(
                    SETTLEMENT.root / SETTLEMENT.header, BUILD / "mutant" / SETTLEMENT.header
                )
            replace_once(header, old, new)
            _, output = source.esbmc(harness, BUILD / "mutant", *options)
            # A mutant must be refuted; one that no longer compiles proves nothing.
            if "VERIFICATION FAILED" not in output:
                fail(f"{harness} refutes `{new}`", output)
    # A theorem without a proof builds; both the build check and the audit must refuse it.
    lean = BUILD / "lean"
    shutil.copytree(FORMAL / "lean", lean, dirs_exist_ok=True)
    planted = "\ntheorem planted : 1 = 2 := sorry\n"
    for name, text in (
        ("Simplex/Quorum.lean", planted),
        ("Axioms.lean", planted + "#print axioms planted\n"),
    ):
        path = lean / name
        path.write_text(path.read_text() + text)
        try:
            theorems(lean)
        except SystemExit as refused:
            if "sorry" not in str(refused):
                raise
        else:
            fail(f"a theorem without a proof in {name} is refused")
        shutil.copyfile(FORMAL / "lean" / name, path)
    extracted = (
        len(STORAGE_MUTANTS)
        + len(ENTRY_MUTANTS)
        + len(PUBLICATION_MUTANTS)
        + len(COMPLETION_MUTANTS)
        + len(CONNECTED_MUTANTS)
        + len(RECEIVING_MUTANTS)
        + len(RETURNED_MUTANTS)
        + len(KEPT_MUTANTS)
        + len(PRICES_MUTANTS)
        + len(RENT_MUTANTS)
        + len(POOL_MUTANTS)
    )
    extracted += sum(map(len, TRIAL_MUTANTS.values()))
    extracted += sum(map(len, BUILDER_MUTANTS.values()))
    extracted += sum(map(len, WORD_MUTANTS.values()))
    count = sum(len(broken) for _, broken in headers) + extracted + 2
    print(f"mutants of a transaction: {count} refused")


def mutants() -> None:
    transaction_mutants()
    state_mutants()


def named_once() -> None:
    """A second constant of one name would change what an earlier table asks for."""
    seen: set[str] = set()
    for name in re.findall(
        r"^([A-Z][A-Z0-9_]*)(?:: [^=\n]+)? = ", Path(__file__).read_text(), re.M
    ):
        if name in seen:
            fail(f"{name} is defined once")
        seen.add(name)


def main() -> None:
    named_once()
    checks = {
        "theorems": theorems,
        "bounded": bounded,
        "mutants": mutants,
        "copy": copies,
        "data": cell_data,
    }
    chosen = sys.argv[1:] or list(checks)
    checks |= {"mutants-transaction": transaction_mutants, "mutants-state": state_mutants}
    if chosen == ["statements"]:
        print(statements(FORMAL / "lean"), end="")
        return
    for name in chosen:
        if name not in checks:
            sys.exit(__doc__)
    for name in chosen:
        checks[name]()


if __name__ == "__main__":
    main()
