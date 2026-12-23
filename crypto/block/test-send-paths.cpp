/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The node holds two implementations of a single internal send: the checked settlement and the
// original handler. This runs random sends through the action phase twice, once as the node does
// and once with the original handler forced, and requires the same outcome in every field.
//
// Usage: test-send-paths [seed] [cases]
#include <algorithm>
#include <array>
#include <charconv>
#include <initializer_list>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "block/block-parse.h"
#include "block/transaction.h"
#include "vm/cells/CellBuilder.h"
#include "vm/dict.h"

namespace block::transaction {
extern thread_local int plain_stop;
extern thread_local int plain_layout;
}  // namespace block::transaction

namespace {

constexpr td::uint64 kDefaultSeed = 17;
constexpr td::uint64 kDefaultCases = 500000;
// With fewer cases the coverage floors below would be noise.
constexpr td::uint64 kMinCases = 20000;

// Values of `plain_stop`: leave the choice to the node, or never enter the checked settlement.
constexpr int kNodeChoice = -1;
constexpr int kOriginalOnly = 6;

void require(bool ok, const char* message) {
  if (!ok) {
    throw std::runtime_error(message);
  }
}

// The engine's sequence is fixed by the standard, unlike that of the library's distributions, so a
// seed gives the same cases everywhere.
class Random {
 public:
  explicit Random(td::uint64 seed) : engine_(seed) {
  }
  td::uint64 next() {
    return engine_();
  }
  // Below `n`, which is not zero.
  td::uint64 below(td::uint64 n) {
    return engine_() % n;
  }
  bool one_in(td::uint64 n) {
    return below(n) == 0;
  }
  td::uint64 pick(std::initializer_list<td::uint64> choices) {
    return choices.begin()[below(choices.size())];
  }

 private:
  std::mt19937_64 engine_;
};

td::RefInt256 pow2(int bit) {
  auto x = td::zero_refint();
  x.write().set_pow2(bit);
  return x;
}

// Any amount up to just above 2^120, where the checked settlement hands over.
td::RefInt256 random_amount(Random& rnd) {
  switch (rnd.below(8)) {
    case 0:
      return td::make_refint(rnd.below(4));
    case 1:
      return td::make_refint(rnd.below(100000));
    case 2:
      return td::make_refint(rnd.below(1 << 24));
    case 3:
      return td::make_refint(rnd.below(1ULL << 40));
    case 4:
      return td::make_refint(rnd.next() >> 1);
    case 5:
      return pow2(64) + td::make_refint(rnd.below(1000));
    case 6:
      return pow2(119) + td::make_refint(rnd.next() >> 1);
    default:
      return pow2(120) + td::make_refint(static_cast<long long>(rnd.below(5)) - 2);
  }
}

block::MsgPrices random_prices(Random& rnd) {
  // Half of the schedules are near real ones, so that many sends can be paid for.
  if (rnd.one_in(2)) {
    const auto lump = rnd.pick({1000000, 10000000, rnd.below(1 << 20)});
    const auto bit = rnd.pick({65536000, 655360000, rnd.below(1 << 24)});
    const auto cell = rnd.pick({6553600000, 65536000000, rnd.below(1ULL << 34)});
    return block::MsgPrices(lump, bit, cell, 98304, static_cast<td::uint32>(rnd.pick({21845, rnd.below(65537)})), 0);
  }
  // 2^62 and 2^48 are the first prices out of the range of the checked settlement, 65537 the first fraction.
  const bool wide = rnd.one_in(4);
  const auto lump = rnd.pick({0, 1, 1000000, rnd.below(1ULL << 40), (1ULL << 62) - 1, wide ? 1ULL << 62 : 0});
  const auto bit = rnd.pick({0, 1, 65535, rnd.below(1ULL << 48), (1ULL << 48) - 1, wide ? 1ULL << 48 : 0});
  // Below 262144 a cell that is only read costs nothing.
  const auto cell =
      rnd.pick({0, 1, 262143, 262144, rnd.below(1ULL << 48), (1ULL << 48) - 1, wide ? 1ULL << 48 : 262144});
  const auto first = rnd.pick({0, 1, 32768, 65535, 65536, wide ? 65537U : 65536U});
  return block::MsgPrices(lump, bit, cell, 98304, static_cast<td::uint32>(first), 0);
}

// A tree with shared cells and nested Merkle proofs. Every cell made is added to `pool`.
td::Ref<vm::Cell> random_tree(Random& rnd, unsigned depth, std::vector<td::Ref<vm::Cell>>& pool) {
  vm::CellBuilder b;
  for (auto bits = rnd.pick({0, 1, 8, 64, 500, 1023}); bits;) {
    const auto n = static_cast<unsigned>(std::min<td::uint64>(bits, 32));
    b.store_long(static_cast<long long>(rnd.next() >> (64 - n)), n);
    bits -= n;
  }
  const auto refs = depth ? rnd.below(4) : 0;
  for (td::uint64 i = 0; i < refs; i++) {
    b.store_ref(!pool.empty() && rnd.one_in(3) ? pool[rnd.below(pool.size())] : random_tree(rnd, depth - 1, pool));
  }
  auto cell = b.finalize();
  if (rnd.one_in(6)) {
    cell = vm::CellBuilder::create_merkle_proof(cell);
  }
  pool.push_back(cell);
  return cell;
}

td::Ref<vm::Cell> extra_currency(td::uint64 amount) {
  vm::CellBuilder value;
  require(block::tlb::t_VarUInteger_32.store_integer_value(value, *td::make_refint(amount)), "extra currency");
  vm::Dictionary dict{32};
  require(dict.set_builder(td::BitArray<32>{7}, value), "extra currency");
  return dict.get_root_cell();
}

struct Case {
  int from;
  int to;
  unsigned mode;
  bool special = false;
  td::RefInt256 balance;
  td::RefInt256 value;
  td::Ref<vm::Cell> balance_extra;
  td::Ref<vm::Cell> value_extra;
  block::ActionPhaseConfig cfg;
  td::Ref<vm::Cell> actions;
  bool excluded = false;  // whether a condition of the checked settlement is broken on purpose
};

// The proposed message. Its source is empty: the action phase fills it in, which can push a message
// over the size of a cell and make it move the init or the body to a cell of its own.
td::Ref<vm::Cell> random_message(Random& rnd, const Case& c) {
  td::Bits256 recipient;
  recipient.set_ones();
  vm::CellBuilder b;
  // int_msg_info$0 ihr_disabled bounce bounced src:addr_none$00
  b.store_long(0, 1).store_long(!rnd.one_in(12), 1).store_long(rnd.below(2), 1).store_long(rnd.below(2), 1);
  b.store_zeroes(2);
  // dest:addr_std$10 without anycast
  b.store_long(4, 3).store_long(c.to, 8);
  require(b.store_bits_bool(recipient), "address");
  require(block::tlb::t_Tomis.store_integer_ref(b, c.value) && b.store_maybe_ref(c.value_extra), "value");
  // The proposed extra flags, forwarding fee and times. The last three are replaced.
  require(block::tlb::t_Tomis.store_integer_ref(b, td::make_refint(rnd.one_in(4) ? rnd.below(5) : 0)), "flags");
  require(block::tlb::t_Tomis.store_integer_ref(b, td::make_refint(rnd.one_in(4) ? rnd.next() >> 1 : 0)), "fee");
  b.store_long(static_cast<long long>(rnd.next()), 64).store_long(static_cast<long long>(rnd.below(1ULL << 32)), 32);

  std::vector<td::Ref<vm::Cell>> pool;
  if (rnd.one_in(2)) {
    vm::CellBuilder init;
    if (rnd.one_in(3)) {
      init.store_long(32 + rnd.below(9), 6);  // fixed_prefix_length
    } else {
      init.store_zeroes(1);
    }
    if (rnd.one_in(3)) {
      init.store_long(4 + rnd.below(4), 3);  // special
    } else {
      init.store_zeroes(1);
    }
    const bool full = !rnd.one_in(4);
    init.store_long(full ? 6 : 0, 3);  // code and data, no library
    if (full) {
      init.store_ref(random_tree(rnd, static_cast<unsigned>(rnd.below(3)), pool));
      init.store_ref(random_tree(rnd, static_cast<unsigned>(rnd.below(3)), pool));
    }
    if (rnd.one_in(3)) {
      b.store_long(3, 2).store_ref(init.finalize());
    } else {
      b.store_long(2, 2).append_builder(init);
    }
  } else {
    b.store_zeroes(1);
  }

  if (rnd.one_in(3)) {
    const bool shared = !pool.empty() && rnd.one_in(4);
    b.store_long(1, 1).store_ref(shared ? pool[rnd.below(pool.size())]
                                        : random_tree(rnd, static_cast<unsigned>(rnd.below(5)), pool));
    return b.finalize();
  }
  b.store_zeroes(1);
  const td::uint64 room = 1023 - b.size();
  // The source adds 265 bits, the final amounts up to 15 bytes. Lengths around what is then left
  // reach the few messages that fit once the init, but not the body, is moved.
  const auto taken = 265 + 8 * rnd.below(16);
  const auto edge = (room > taken ? room - taken : 0) + rnd.below(12);
  auto bits = std::min(room, rnd.pick({0, 1, 100, edge, edge, room, rnd.below(room + 1)}));
  while (bits) {
    const auto n = static_cast<unsigned>(std::min<td::uint64>(bits, 32));
    b.store_long(static_cast<long long>(rnd.next() >> (64 - n)), n);
    bits -= n;
  }
  if (rnd.one_in(3) && b.size_refs() < 4) {
    b.store_ref(random_tree(rnd, static_cast<unsigned>(rnd.below(4)), pool));
  }
  return b.finalize();
}

Case random_case(Random& rnd) {
  Case c;
  c.from = rnd.one_in(2) ? 0 : -1;
  c.to = rnd.one_in(2) ? 0 : -1;
  c.mode = static_cast<unsigned>(rnd.below(4));
  // The encoding of an amount ends below 2^120.
  c.value = std::min(random_amount(rnd), pow2(120) - td::make_refint(1));
  switch (rnd.below(4)) {
    case 0:
      c.balance = random_amount(rnd);
      break;
    case 1:
      // Around the value, where the last unit decides.
      c.balance = c.value + td::make_refint(static_cast<long long>(rnd.below(5)) - 2);
      break;
    case 2:
      c.balance = c.value + td::make_refint(rnd.below(1ULL << 28));
      break;
    default:
      c.balance = c.value + random_amount(rnd);
      break;
  }
  if (c.balance->sgn() < 0) {
    c.balance = td::zero_refint();
  }

  auto& cfg = c.cfg;
  cfg.global_version = 17;
  cfg.action_fine_enabled = cfg.bounce_on_fail_enabled = cfg.message_skip_enabled = true;
  cfg.disable_custom_fess = cfg.disable_anycast = true;
  cfg.extra_currency_v2 = !rnd.one_in(5);
  cfg.disable_ihr_flag = !rnd.one_in(10);
  cfg.fwd_mc = random_prices(rnd);
  cfg.fwd_std = random_prices(rnd);
  auto& limits = cfg.size_limits;
  limits.max_msg_cells = static_cast<td::uint32>(rnd.pick({0, 1, 2, 3, 7, 20, 8192, 8192, 8192, 8192}));
  limits.max_msg_bits = static_cast<td::uint32>(rnd.pick({0, 600, 3000, 1 << 21, 1 << 21, 1 << 21, 1 << 21}));
  limits.max_total_msg_cells = static_cast<td::uint32>(rnd.pick({1, 2, 3, 5, 21, 20480, 20480, 20480, 20480}));
  limits.max_total_msg_bits = static_cast<td::uint32>(rnd.pick({700, 1500, 5000, 5 << 20, 5 << 20, 5 << 20}));

  // One case in eight breaks one condition of the checked settlement, which must then stay out.
  bool second = false;
  if (rnd.one_in(8)) {
    c.excluded = true;
    switch (rnd.below(11)) {
      case 0:
        cfg.global_version = rnd.one_in(2) ? 16 : 18;
        break;
      case 1:
        cfg.action_fine_enabled = false;
        break;
      case 2:
        cfg.message_skip_enabled = false;
        break;
      case 3:
        cfg.disable_custom_fess = false;
        break;
      case 4:
        c.special = true;
        break;
      case 5:
        c.mode |= static_cast<unsigned>(rnd.pick({4, 8, 16, 32, 64, 128, 160}));
        break;
      case 6:
        second = true;
        break;
      case 7:
        c.balance_extra = extra_currency(100);
        break;
      case 8:
        c.balance_extra = extra_currency(100);
        c.value_extra = extra_currency(1 + rnd.below(200));
        break;
      case 9:
        limits.max_msg_cells = 8193;
        break;
      default:
        limits.max_msg_bits = (1 << 21) + 1;
        break;
    }
  }

  const auto message = random_message(rnd, c);
  // out_list$_ prev:^(OutList n) action:OutAction, with action_send_msg#0ec3c86d
  auto list = vm::CellBuilder().finalize();
  for (int i = 0; i <= static_cast<int>(second); i++) {
    vm::CellBuilder node;
    list = node.store_ref(list).store_long(0x0ec3c86d, 32).store_long(c.mode, 8).store_ref(message).finalize();
  }
  c.actions = list;
  return c;
}

struct Outcome {
  std::string text;
  int layout;  // of the message that the checked settlement committed, or -1
  int code;
  bool skipped;
};

std::string show(const td::RefInt256& x) {
  return x.is_null() ? "null" : td::dec_string(x);
}

std::string show(const td::Ref<vm::Cell>& cell) {
  return cell.is_null() ? "null" : cell->get_hash().to_hex();
}

std::string show(const block::CurrencyCollection& x) {
  return show(x.tomis) + "/" + show(x.extra);
}

Outcome run(const Case& c, const block::WorkchainSet& chains, int stop) {
  td::Bits256 sender;
  sender.set_zero();
  if (!c.special) {
    sender.set_ones();
  }
  block::Account account(c.from, sender.cbits());
  require(account.init_new(100), "account");
  account.is_special = c.special;
  account.balance = block::CurrencyCollection(c.balance, c.balance_extra);
  block::transaction::Transaction tx(account, block::transaction::Transaction::tr_ord, 1000, 100);
  auto cfg = c.cfg;
  cfg.workchains = &chains;
  tx.compute_phase = std::make_unique<block::ComputePhase>();
  tx.compute_phase->success = true;
  tx.compute_phase->gas_fees = td::zero_refint();
  tx.compute_phase->actions = c.actions;
  tx.msg_balance_remaining.set_zero();
  tx.total_fees.set_zero();
  block::transaction::plain_stop = stop;
  block::transaction::plain_layout = -1;
  const bool ok = tx.prepare_action_phase(cfg);
  require(tx.action_phase != nullptr, "no action phase");
  const auto& ap = *tx.action_phase;

  std::string text;
  auto field = [&](const char* name, const auto& value) {
    text += name;
    text += '=';
    if constexpr (requires { std::to_string(value); }) {
      text += std::to_string(value);
    } else {
      text += show(value);
    }
    text += ' ';
  };
  field("ok", ok);
  field("result_code", ap.result_code);
  field("result_arg", ap.result_arg);
  field("success", ap.success);
  field("valid", ap.valid);
  field("no_funds", ap.no_funds);
  field("bounce", ap.bounce);
  field("need_bounce_on_fail", ap.need_bounce_on_fail);
  field("action_list_invalid", ap.action_list_invalid);
  field("state_exceeds_limits", ap.state_exceeds_limits);
  field("acc_delete_req", ap.acc_delete_req);
  field("acc_status_change", ap.acc_status_change);
  field("tot_actions", ap.tot_actions);
  field("spec_actions", ap.spec_actions);
  field("skipped_actions", ap.skipped_actions);
  field("msgs_created", ap.msgs_created);
  field("tot_msg_cells", ap.tot_msg_cells);
  field("tot_msg_bits", ap.tot_msg_bits);
  field("phase_end_lt", ap.end_lt);
  field("action_fine", ap.action_fine);
  field("fail_action_fine", ap.fail_action_fine);
  field("total_action_fees", ap.total_action_fees);
  field("total_fwd_fees", ap.total_fwd_fees);
  field("remaining_balance", ap.remaining_balance);
  field("reserved_balance", ap.reserved_balance);
  field("balance", tx.balance);
  field("total_fees", tx.total_fees);
  field("msg_balance_remaining", tx.msg_balance_remaining);
  field("end_lt", tx.end_lt);
  for (const auto& message : ap.out_msgs) {
    field("phase_message", message);
  }
  for (const auto& message : tx.out_msgs) {
    field("message", message);
  }
  return {std::move(text), block::transaction::plain_layout, ap.result_code, ap.skipped_actions != 0};
}

std::optional<td::uint64> parse(std::string_view text) {
  td::uint64 value = 0;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
  return error == std::errc{} && end == text.data() + text.size() ? std::optional{value} : std::nullopt;
}

int compare(td::uint64 seed, td::uint64 cases) {
  Random rnd(seed);
  block::WorkchainSet chains;
  auto& wc = chains[0];
  wc = td::Ref<block::WorkchainInfo>{true};
  wc.write().workchain = 0;
  wc.write().min_addr_len = wc.write().max_addr_len = 256;
  wc.write().accept_msgs = true;

  td::uint64 mismatches = 0;
  td::uint64 checked = 0;
  std::array<td::uint64, 3> layouts{};
  std::map<std::string, td::uint64> results;
  for (td::uint64 i = 0; i < cases; i++) {
    const auto c = random_case(rnd);
    const auto node = run(c, chains, kNodeChoice);
    const auto original = run(c, chains, kOriginalOnly);
    require(original.layout == -1, "the original handler was not forced");
    require(!c.excluded || node.layout == -1, "the checked settlement took a send outside its conditions");
    if (node.layout >= 0) {
      ++checked;
      ++layouts.at(static_cast<std::size_t>(node.layout));
      ++results[node.skipped ? "skipped" : std::to_string(node.code)];
    }
    if (node.text != original.text && ++mismatches <= 5) {
      std::cout << "MISMATCH seed " << seed << " case " << i << " from " << c.from << " to " << c.to << " mode "
                << c.mode << " balance " << show(c.balance) << " value " << show(c.value) << " layout " << node.layout
                << "\n  node:     " << node.text << "\n  original: " << original.text << "\n";
    }
  }

  std::cout << "seed " << seed << " cases " << cases << " checked " << checked << " original " << cases - checked
            << " mismatches " << mismatches << "\n";
  bool covered = true;
  // Agreement means nothing for results that the checked settlement never reached. The floors are
  // well below the shares that the generator gives.
  auto expect = [&](const std::string& name, td::uint64 count, td::uint64 one_in) {
    std::cout << "  " << name << " " << count << "\n";
    if (count < cases / one_in) {
      std::cout << "  too few: expected at least " << cases / one_in << "\n";
      covered = false;
    }
  };
  expect("checked", checked, 2);
  expect("message as proposed", layouts[0], 3);
  expect("init moved to a cell", layouts[1], 4000);
  expect("body moved to a cell", layouts[2], 50);
  expect("sent", results["0"], 20);
  expect("skipped", results["skipped"], 20);
  expect("not enough funds", results["37"], 50);
  expect("message too big", results["40"], 50);
  expect("total size too big", results["47"], 200);
  return mismatches == 0 && covered ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  // Refused messages are logged, and most random ones are refused.
  SET_VERBOSITY_LEVEL(verbosity_FATAL);
  const auto seed = argc > 1 ? parse(argv[1]) : kDefaultSeed;
  const auto cases = argc > 2 ? parse(argv[2]) : kDefaultCases;
  if (argc > 3 || !seed || !cases || *cases < kMinCases) {
    std::cerr << "usage: " << argv[0] << " [seed] [cases], with at least " << kMinCases << " cases\n";
    return 2;
  }
  try {
    return compare(*seed, *cases);
  } catch (const std::exception& error) {
    std::cerr << error.what() << "\n";
  } catch (const vm::VmError& error) {
    std::cerr << error.get_msg() << "\n";
  } catch (const vm::CellBuilder::CellWriteError&) {
    std::cerr << "a generated message does not fit a cell\n";
  }
  return 1;
}
