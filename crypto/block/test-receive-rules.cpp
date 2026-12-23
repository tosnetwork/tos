/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The receiving side of a transfer against the rules printed by its proved definitions
// (formal/lean/Transfer/Receive.lean): rent, credit, gas, fine and bounce of a message that fails.
//
// Random accounts, prices and messages go through the phases of a transaction, in the order of the
// collator. The gas used, the fine and the size of the bounce are read from the phases; every
// amount that follows from them must be the one of the rules. Each case is then repeated with the
// value and with the balance set to where the outcome changes, and one unit beside it.
//
//   test-receive-rules [cases [seed]]
#include <cstring>
#include <iostream>
#include <map>
#include <random>
#include <stdexcept>
#include <string>

#include "../../formal/rules/receive.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/transaction.h"
#include "td/utils/logging.h"
#include "vm/boc.h"
#include "vm/cells/CellBuilder.h"
#include "vm/vm.h"

namespace {
using receive_rules::u128;
using vm::CellBuilder;
using Cell = td::Ref<vm::Cell>;

void require(bool ok, const char* message) {
  if (!ok) {
    throw std::runtime_error(message);
  }
}

td::RefInt256 wide(u128 value) {
  return (td::make_refint(static_cast<td::uint64>(value >> 64)) << 64) +
         td::make_refint(static_cast<td::uint64>(value));
}

std::string text(u128 value) {
  return wide(value)->to_dec_string();
}

void coins(CellBuilder& b, u128 value) {
  require(block::tlb::t_Tomis.store_integer_ref(b, wide(value)), "an amount is stored");
}

void small(CellBuilder& b, td::uint64 value) {
  require(block::store_UInt7(b, value), "a size is stored");
}

struct Random {
  std::mt19937_64 source;
  td::uint64 below(td::uint64 end) {
    return source() % end;
  }
  // Every width is as likely as another.
  u128 amount(unsigned bits) {
    unsigned width = static_cast<unsigned>(below(bits + 1));
    u128 value = u128{source()} << 64;
    value |= source();
    return width == 0 ? 0 : value >> (128 - width);
  }
};

enum Failure { no_state, throws, throws_accepted, no_gas_left, refused_send, refused_send_kept, failures };

struct Case {
  bool mc, from_mc, bounce;
  Failure failure;
  unsigned flags, body_cells, sent_cells;
  u128 balance, owed, value;
  td::uint64 cells, bits, seconds;
  block::StoragePrices rent;
  block::MsgPrices std_prices, mc_prices;
  td::uint64 flat_limit, flat_price, gas_price, gas_limit;
};

Case draw(Random& r) {
  Case c;
  c.mc = r.below(2);
  c.from_mc = r.below(2);
  c.bounce = r.below(4) != 0;
  c.failure = static_cast<Failure>(r.below(failures));
  c.flags = static_cast<unsigned>(r.below(4));
  c.body_cells = static_cast<unsigned>(r.below(4));
  c.sent_cells = static_cast<unsigned>(r.below(5));
  c.balance = r.amount(118);
  c.owed = r.below(2) ? r.amount(62) : 0;
  c.value = r.amount(118);
  c.cells = static_cast<td::uint64>(r.amount(18));
  c.bits = static_cast<td::uint64>(r.amount(28));
  c.seconds = r.below(8) ? r.below(1000000000) : 0;
  auto price = [&](unsigned bits) { return static_cast<td::uint64>(r.amount(bits)); };
  // In braces, so that the prices are drawn in this order.
  c.rent = block::StoragePrices{1, price(16), price(22), price(16), price(22)};
  auto prices = [&] {
    return block::MsgPrices{price(40), price(36), price(40), 0, static_cast<td::uint32>(r.below(65536)), 0};
  };
  c.std_prices = prices();
  c.mc_prices = prices();
  c.gas_price = price(44);
  c.flat_limit = r.below(200);
  c.flat_price = price(30);
  c.gas_limit = 1000 + r.below(5000);
  if (r.below(16) == 0) {
    // Only the fine costs something, so it alone decides whether there is a bounce.
    c.std_prices.lump_price = c.mc_prices.lump_price = c.gas_price = c.flat_price = 0;
  }
  return c;
}

constexpr tos::UnixTime now = 2000000000;

void address(CellBuilder& b, bool mc, unsigned char fill) {
  td::Bits256 id;
  std::memset(id.data(), fill, 32);
  require(b.store_long_bool(4, 3) && b.store_long_bool(mc ? -1 : 0, 8) && b.store_bits_bool(id), "an address");
}

// Different cells, so that each of them is counted.
Cell chain(unsigned cells) {
  Cell last;
  for (unsigned i = 0; i < cells; i++) {
    CellBuilder b;
    b.store_long(i, 32);
    if (last.not_null()) {
      b.store_ref(last);
    }
    last = b.finalize();
  }
  return last;
}

// The message the contract sends: far more than it has, so that the send is refused and fined.
Cell unpayable(const Case& c) {
  CellBuilder b;
  b.store_long(4, 4).store_zeroes(2);
  address(b, c.from_mc, 0x55);
  coins(b, (u128{1} << 120) - 1);
  b.store_zeroes(1 + 4 + 4 + 64 + 32).store_zeroes(1);
  if (c.sent_cells) {
    b.store_long(1, 1).store_ref(chain(c.sent_cells));
  } else {
    b.store_zeroes(1);
  }
  return b.finalize();
}

Cell code(Failure failure) {
  const char* text = "";
  switch (failure) {
    case throws:
      text = "f232";  // 50 THROW
      break;
    case throws_accepted:
      text = "f800f232";  // ACCEPT 50 THROW
      break;
    case no_gas_left:
      text = "90ea";  // <{ }> PUSHCONT AGAIN
      break;
    case refused_send:
      text = "f800ed448010fb00";  // ACCEPT c4 PUSHCTR 16 PUSHINT SENDRAWMSG
      break;
    case refused_send_kept:
      text = "f800ed4470fb00";  // ACCEPT c4 PUSHCTR 0 PUSHINT SENDRAWMSG
      break;
    default:
      throw std::runtime_error("no code");
  }
  auto bytes = td::hex_decode(td::Slice(text)).move_as_ok();
  return CellBuilder().store_bytes(bytes).finalize();
}

td::Ref<vm::CellSlice> shard_account(const Case& c) {
  CellBuilder b;
  b.store_long(1, 1);
  address(b, c.mc, 0x77);
  small(b, c.cells);
  small(b, c.bits);
  b.store_zeroes(3).store_long(now - c.seconds, 32);
  b.store_long(c.owed != 0, 1);
  if (c.owed) {
    coins(b, c.owed);
  }
  b.store_long(10, 64);
  coins(b, c.balance);
  b.store_zeroes(1);
  if (c.failure == no_state) {
    b.store_zeroes(2);
  } else {
    b.store_long(1, 1).store_zeroes(2).store_long(3, 2).store_zeroes(1);
    b.store_ref(code(c.failure)).store_ref(unpayable(c));
  }
  CellBuilder shard;
  shard.store_ref(b.finalize()).store_zeroes(256).store_long(9, 64);
  return vm::load_cell_slice_ref(shard.finalize());
}

Cell message(const Case& c) {
  CellBuilder b;
  b.store_long(c.bounce ? 6 : 4, 4);
  address(b, c.from_mc, 0x55);
  address(b, c.mc, 0x77);
  coins(b, c.value);
  b.store_zeroes(1);
  coins(b, c.flags);
  b.store_zeroes(4).store_long(5, 64).store_long(now - 5, 32).store_zeroes(1);
  if (c.body_cells) {
    b.store_long(1, 1).store_ref(chain(c.body_cells));
  } else {
    b.store_zeroes(1);
  }
  return b.finalize();
}

// What the rules need to know of one run.
struct Seen {
  u128 rent_due, spent, fee;
  bool bounced;
};

u128 narrow(const td::RefInt256& value) {
  if (value.is_null()) {
    return 0;
  }
  require(value->is_valid() && td::sgn(value) >= 0 && value->bit_size(false) <= 128, "an amount fits 128 bits");
  u128 result = 0;
  for (char digit : value->to_dec_string()) {
    result = result * 10 + static_cast<unsigned>(digit - '0');
  }
  return result;
}

struct Checker {
  const Case& c;
  void same(const char* what, u128 node, u128 rule) const {
    if (node != rule) {
      throw std::runtime_error(std::string(what) + ": the node has " + text(node) + ", the rules " + text(rule));
    }
  }
};

Seen check(const Case& c, std::map<std::string, unsigned>& paths) {
  namespace rules = receive_rules;
  const Checker is{c};

  td::Bits256 id;
  std::memset(id.data(), 0x77, 32);
  block::Account account(c.mc ? -1 : 0, id.cbits());
  require(account.unpack(shard_account(c), now, false), "the account is read");
  account.block_lt = 100;

  block::WorkchainSet chains;
  auto& base = chains[0];
  base = td::Ref<block::WorkchainInfo>{true};
  base.write().workchain = 0;
  base.write().min_addr_len = base.write().max_addr_len = 256;
  base.write().accept_msgs = true;

  const std::vector<block::StoragePrices> rents{c.rent};
  // Accounts frozen or deleted for debt are outside the rules: no debt here reaches this limit.
  const auto limit = td::make_refint(1) << 63;
  block::StoragePhaseConfig storage(&rents, limit, limit);
  storage.enable_due_payment = true;
  block::ComputePhaseConfig compute;
  compute.gas_price = c.gas_price;
  compute.gas_limit = compute.special_gas_limit = c.gas_limit;
  compute.flat_gas_limit = c.flat_limit;
  compute.flat_gas_price = c.flat_price;
  compute.compute_threshold();
  compute.disable_anycast = true;
  block::ActionPhaseConfig action;
  action.bounce_msg_body = 256;
  action.fwd_std = c.std_prices;
  action.fwd_mc = c.mc_prices;
  action.workchains = &chains;
  action.action_fine_enabled = action.bounce_on_fail_enabled = action.message_skip_enabled = true;
  action.disable_custom_fess = action.reserve_extra_enabled = action.extra_currency_v2 = true;
  action.disable_ihr_flag = action.disable_anycast = true;
  storage.global_version = compute.global_version = action.global_version = 17;

  // The phases of an ordinary transaction, as the collator runs them.
  block::transaction::Transaction tx(account, block::transaction::Transaction::tr_ord, 101, now, message(c));
  require(tx.unpack_input_msg(false, &action), "the message is read");
  require(tx.bounce_enabled == c.bounce, "the bounce flag is read");
  if (tx.bounce_enabled) {
    require(tx.prepare_storage_phase(storage, true) && tx.prepare_credit_phase(), "rent, then credit");
  } else {
    require(tx.prepare_credit_phase() && tx.prepare_storage_phase(storage, true, true), "credit, then rent");
  }
  const u128 funded = narrow(tx.balance.tomis), remaining = narrow(tx.msg_balance_remaining.tomis);
  require(tx.prepare_compute_phase(compute), "the compute phase");
  if (tx.compute_phase->success) {
    require(tx.prepare_action_phase(action), "the action phase");
  }
  // A failed send returns the message only if the contract asked for it.
  const bool returned = !tx.compute_phase->success || c.failure == refused_send;
  require(!tx.compute_phase->success || (tx.action_phase->bounce == returned && !tx.action_phase->state_exceeds_limits),
          "the action phase returns the message when it was asked to");
  if (tx.bounce_enabled && returned) {
    require(tx.prepare_bounce_phase(action), "the bounce phase");
  }

  // The rules, in the order of `Transfer.Printed.receiving`.
  const u128 rent = rules::due(c.mc ? c.rent.mc_bit_price : c.rent.bit_price,
                               c.mc ? c.rent.mc_cell_price : c.rent.cell_price, c.cells, c.bits, c.seconds, c.owed);
  const u128 has = c.bounce ? c.balance : rules::sum(c.balance, c.value);
  const u128 paid = rules::lesser(rent, has);
  const u128 owed = rules::left(rent, paid);
  const u128 funds = c.bounce ? rules::sum(rules::left(has, paid), c.value) : rules::left(has, paid);
  is.same("rent paid", narrow(tx.storage_phase->fees_collected), paid);
  is.same("rent owed", narrow(tx.storage_phase->fees_due), owed);
  is.same("the debt kept", narrow(tx.due_payment), owed);
  is.same("the time the rent is paid to", tx.last_paid, now);
  is.same("the value credited", narrow(tx.credit_phase->credit.tomis), c.value);
  is.same("the balance after rent and credit", funded, funds);
  // Rent can eat into a value that was credited first; the rest buys the gas.
  is.same("what remains of the value", remaining, c.bounce ? c.value : rules::lesser(c.value, funds));

  const auto& run = *tx.compute_phase;
  require(!run.success || (tx.action_phase && !tx.action_phase->success), "every message of this test fails");
  u128 gas = 0;
  if (run.skip_reason == block::ComputePhase::sk_none) {
    gas = rules::gas_fee(c.flat_limit, c.flat_price, c.gas_price, run.gas_used);
  }
  is.same("the gas fee", narrow(run.gas_fees), gas);
  const u128 fine = tx.action_phase ? narrow(tx.action_phase->action_fine) : 0;
  const u128 spent = rules::sum(gas, fine);
  require(spent <= funds, "no more is spent than there is");

  u128 balance = rules::left(funds, spent), back_fee = 0, fee = 0;
  std::string path = run.skip_reason ? "skipped"
                     : run.success   ? (returned ? "fined, returned" : "fined, kept")
                                     : "failed";
  const bool bounces = c.bounce && returned;
  require(bool(tx.bounce_phase) == bounces, "a bounce is tried when the rules say so");
  if (bounces) {
    const auto& phase = *tx.bounce_phase;
    const auto& price = c.mc || c.from_mc ? c.mc_prices : c.std_prices;
    fee = rules::forward(price.lump_price, price.bit_price, price.cell_price, phase.msg_cells, phase.msg_bits);
    const bool sent = rules::returns(c.value, spent, fee);
    path += sent ? ", bounced" : ", bounce unpaid";
    require(phase.ok == sent && phase.nofunds == !sent, "a bounce is sent when the value pays for it");
    require(tx.out_msgs.size() == (sent ? 1 : 0), "only the bounce leaves");
    if (sent) {
      back_fee = rules::first(price.first_frac, fee);
      const u128 back = rules::left(c.value, spent);
      balance = rules::left(balance, back);
      is.same("the fee collected for the bounce", phase.fwd_fees_collected, back_fee);
      is.same("the fee that goes with the bounce", phase.fwd_fees, rules::left(fee, back_fee));
      // The proved consequence: a bounce leaves the account as it was, less the rent.
      is.same("the balance after a bounce", balance, c.balance - paid);
      block::gen::CommonMsgInfo::Record_int_msg_info info;
      auto cs = vm::load_cell_slice(tx.out_msgs.front());
      block::CurrencyCollection value;
      require(tlb::unpack(cs, info) && value.unpack(info.value) && value.extra.is_null(), "the bounce is read");
      require(!info.bounce && info.bounced, "a bounce does not bounce");
      CellBuilder ends;
      address(ends, c.mc, 0x77);
      address(ends, c.from_mc, 0x55);
      CellBuilder seen;
      seen.append_cellslice(info.src).append_cellslice(info.dest);
      require(ends.finalize()->get_hash() == seen.finalize()->get_hash(), "the bounce goes back to the sender");
      is.same("the value of the bounce", narrow(value.tomis), rules::left(back, fee));
      is.same("the fee in the bounce", narrow(block::tlb::t_Tomis.as_integer(info.fwd_fee)),
              rules::left(fee, back_fee));
    }
  } else {
    require(tx.out_msgs.empty(), "nothing leaves");
  }
  is.same("the balance at the end", narrow(tx.balance.tomis), balance);
  is.same("all fees", narrow(tx.total_fees.tomis), paid + gas + fine + back_fee);
  ++paths[path];
  if (gas + fine > c.value && c.bounce) {
    ++paths["more spent than came"];
  }
  if (owed) {
    ++paths["rent stays owed"];
  }
  return {rent, spent, fee, bounces};
}

std::string show(const Case& c) {
  std::string s = std::string("mc ") + (c.mc ? "1" : "0") + " from_mc " + (c.from_mc ? "1" : "0") + " bounce " +
                  (c.bounce ? "1" : "0") + " failure " + std::to_string(c.failure) + " flags " +
                  std::to_string(c.flags) + " body " + std::to_string(c.body_cells) + " sent " +
                  std::to_string(c.sent_cells);
  s += " balance " + text(c.balance) + " owed " + text(c.owed) + " value " + text(c.value);
  s +=
      " cells " + std::to_string(c.cells) + " bits " + std::to_string(c.bits) + " seconds " + std::to_string(c.seconds);
  s += " gas " + std::to_string(c.gas_price) + "/" + std::to_string(c.flat_limit) + "/" + std::to_string(c.flat_price) +
       "/" + std::to_string(c.gas_limit);
  return s;
}
}  // namespace

int main(int argc, char** argv) {
  SET_VERBOSITY_LEVEL(verbosity_ERROR);
  Case at{};
  try {
    const unsigned long count = argc > 1 ? std::stoul(argv[1]) : 20000;
    Random random{std::mt19937_64(argc > 2 ? std::stoull(argv[2]) : 1)};
    require(vm::init_vm().is_ok(), "the virtual machine starts");
    std::map<std::string, unsigned> paths;
    unsigned long runs = 0;
    auto run = [&](const Case& c) {
      at = c;
      ++runs;
      return check(c, paths);
    };
    // One unit to either side of a value, within what a message can carry.
    auto around = [&](Case c, u128 Case::* field, u128 centre) {
      for (int step : {-1, 0, 1}) {
        if ((step < 0 && centre == 0) || centre >> 118) {
          continue;
        }
        c.*field = step < 0 ? centre - 1 : centre + static_cast<unsigned>(step);
        run(c);
      }
    };
    for (unsigned long i = 0; i < count; i++) {
      const Case c = draw(random);
      const Seen seen = run(c);
      // Rent is taken from the balance, or from the balance and the value.
      around(c, &Case::balance, c.bounce ? seen.rent_due : seen.rent_due - std::min(seen.rent_due, c.value));
      if (seen.bounced) {
        around(c, &Case::value, seen.spent + seen.fee);
        around(c, &Case::value, seen.spent);
      }
    }
    for (const auto& [path, times] : paths) {
      std::cout << path << ": " << times << '\n';
    }
    for (const char* path :
         {"skipped, bounced", "skipped, bounce unpaid", "failed, bounced", "failed, bounce unpaid", "fined, kept",
          "fined, returned, bounced", "fined, returned, bounce unpaid", "more spent than came", "rent stays owed"}) {
      // A run too small to take every path shows nothing, so it is refused.
      require(paths[path] > 0 && paths[path] >= count / 200, path);
    }
    std::cout << "RECEIVE_RULES_OK " << runs << " transactions\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "RECEIVE_RULES_FAILED: " << error.what() << "\n" << show(at) << '\n';
    return 1;
  }
}
