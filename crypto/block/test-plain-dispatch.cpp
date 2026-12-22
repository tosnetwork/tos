/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cctype>
#include <iostream>
#include <stdexcept>

#include "block/send-adapter.h"
#include "block/transaction.h"
#include "vm/cells/CellBuilder.h"

#ifdef TOS_TEST_PLAIN_SEND
namespace block::transaction {
extern thread_local int plain_stop;
extern thread_local int plain_layout;
}  // namespace block::transaction
#endif
namespace {
using namespace block::settlement;

void require(bool ok, const char* message) {
  if (!ok)
    throw std::runtime_error(message);
}

void coins(vm::CellBuilder& b, Amount value) {
  unsigned bytes = 0;
  for (auto x = value; x; x >>= 8)
    ++bytes;
  require(bytes <= 8 && b.store_long_bool(bytes, 4) &&
              (!bytes || b.store_long_bool(static_cast<long long>(value), bytes * 8)),
          "coins");
}

struct Row {
  unsigned balance, body, cells, total;
  Code expected;
  enum Init { absent, retry, shared, exhausted } init = absent;
};

void exercise(unsigned index, int from, int to, unsigned mode, unsigned long long price, Row row) {
  td::Bits256 sender, recipient;
  sender.set_zero();
  recipient.set_ones();
  block::Account account(from, sender.cbits());
  require(account.init_new(100), "account");
  account.balance.tomis = td::make_refint(row.balance);
  const unsigned value = 100000000;
  block::transaction::Transaction tx(account, block::transaction::Transaction::tr_ord, 1000, 100);
  block::WorkchainSet chains;
  auto& wc = chains[0];
  wc = td::Ref<block::WorkchainInfo>{true};
  wc.write().workchain = 0;
  wc.write().min_addr_len = wc.write().max_addr_len = 256;
  wc.write().accept_msgs = true;
  block::ActionPhaseConfig cfg{};
  cfg.workchains = &chains;
  cfg.global_version = 17;
  cfg.action_fine_enabled = cfg.bounce_on_fail_enabled = cfg.message_skip_enabled = true;
  cfg.disable_custom_fess = cfg.extra_currency_v2 = cfg.disable_ihr_flag = cfg.disable_anycast = true;
  cfg.fwd_mc = block::MsgPrices(10000000, 655360000, price, 0, 21845, 0);
  cfg.fwd_std = block::MsgPrices(1000000, 65536000, price, 0, 21845, 0);
  cfg.size_limits.max_msg_cells = row.cells;
  cfg.size_limits.max_total_msg_cells = row.total;
  auto addr = [](vm::CellBuilder& b, int chain, const td::Bits256& bits) {
    require(b.store_long_bool(4, 3) && b.store_long_bool(chain, 8) && b.store_bits_bool(bits), "address");
  };
  // Build the action list without using either the adapter or the production encoder.
  vm::CellBuilder input;
  input.store_long(4, 4).store_zeroes(2);
  addr(input, to, recipient);
  coins(input, value);
  input.store_zeroes(1 + 4 + 4 + 64 + 32);
  const bool retry_init = row.init == Row::retry;
  auto code = vm::CellBuilder().store_long(1, 8).finalize();
  auto data = vm::CellBuilder().store_long(2, 8).finalize();
  auto write_init = [&](vm::CellBuilder& cell) {
    // No prefix, special flags or library. Code and data are present.
    cell.store_long(6, 5).store_ref(code).store_ref(data);
  };
  if (row.init != Row::absent) {
    input.store_long(2, 2);
    write_init(input);
    if (retry_init) {
      input.store_zeroes(1 + row.body);
    } else {
      input.store_long(1, 1).store_ref(row.init == Row::shared ? code : vm::CellBuilder().store_long(3, 8).finalize());
    }
  } else {
    input.store_zeroes(1);
    if (row.balance == 1 && row.body) {
      input.store_long(1, 1).store_ref(vm::CellBuilder().store_zeroes(row.body).finalize());
    } else {
      input.store_zeroes(1 + row.body);
    }
  }
  vm::CellBuilder list;
  list.store_ref(vm::CellBuilder().finalize())
      .store_long(0x0ec3c86d, 32)
      .store_long(mode, 8)
      .store_ref(input.finalize());
  tx.compute_phase = std::make_unique<block::ComputePhase>();
  tx.compute_phase->success = true;
  tx.compute_phase->actions = list.finalize();
  const auto end_lt = tx.end_lt;
  auto schedule = [](const block::MsgPrices& p) {
    return Prices{p.lump_price, p.bit_price, p.cell_price, p.first_frac};
  };
  const auto& limits = cfg.size_limits;
  Context c{cfg.global_version,
            mode,
            1,
            true,
            true,
            account.is_special,
            cfg.action_fine_enabled,
            cfg.disable_custom_fess,
            false,
            false,
            from == -1,
            to == -1,
            schedule(cfg.fwd_mc),
            schedule(cfg.fwd_std),
            limits.max_msg_cells,
            {limits.max_msg_bits, 2, limits.max_total_msg_cells, limits.max_total_msg_bits}};
  Book before{};
  before.balance = row.balance;
  auto d = dispatch(c, before, convert(*account.balance.tomis), convert(td::BigInt256(value)));
  require(d.admitted, "dispatch");
  for (auto flag : {16U, 32U, 64U, 128U}) {
    Context excluded = c;
    excluded.mode |= flag;
    require(!dispatch(excluded, before, convert(*account.balance.tomis), convert(td::BigInt256(value))).admitted,
            "mode fallback");
  }
  for (int bit : {120, 121, 128, 255}) {
    td::BigInt256 wide;
    wide.set_pow2(bit);
    require(!dispatch(c, before, convert(*account.balance.tomis), convert(wide)).admitted, "value fallback");
    if (bit >= 121) {
      Book larger = before;
      larger.balance = convert(wide).value;
      require(!dispatch(c, larger, convert(wide), convert(td::BigInt256(value))).admitted, "balance fallback");
    }
  }
  auto allowed = allowance(d.prices, d.request);
  // The proposed inline body fits before the source is filled in.
  // With two standard addresses the header alone uses at least 649 bits.
  // Only the referenced layout can then carry 580 body bits.
  if (row.init == Row::absent && row.body && row.balance != 1) {
    auto first = end_reading(d.prices, d.request, d.limits, allowed, {0, 0, 0});
    require(first.fits && first.code == Code::sent && 649 + row.body > 1023, "retry");
  }
  auto trial = end_reading(d.prices, d.request, d.limits, allowed, {unsigned(row.body != 0), row.body, 0});
  if (row.init != Row::absent) {
    // Two distinct 8-bit cells. The shared body adds nothing. With a
    // one-cell limit the second init reference already exceeds the budget.
    trial = end_reading(d.prices, d.request, d.limits, allowed, {2, 16, 0});
    if (retry_init) {
      // 703 header bits + 7 inline init bits + 316 body bits exceed
      // 1023. A referenced init saves five bits and adds one cell.
      require(trial.code == Code::sent, "inline init reading");
      trial = end_reading(d.prices, d.request, d.limits, allowed, {3, 21, 0});
    }
    if (row.init == Row::exhausted)
      require(trial.fine == 25000, "one-cell fine");
  }
  td::Ref<vm::Cell> expected;
  if (trial.code == Code::sent) {
    vm::CellBuilder out;
    out.store_long(4, 4);
    addr(out, from, sender);
    addr(out, to, recipient);
    coins(out, trial.net);
    out.store_zeroes(1 + 4);
    coins(out, trial.rest);
    out.store_long(end_lt, 64).store_long(100, 32);
    if (retry_init) {
      vm::CellBuilder init;
      write_init(init);
      out.store_long(3, 2).store_ref(init.finalize()).store_zeroes(1 + row.body);
    } else if (row.init == Row::shared) {
      out.store_long(2, 2);
      write_init(out);
      out.store_long(1, 1).store_ref(code);
    } else {
      out.store_zeroes(1).store_long(row.body != 0, 1);
      if (row.body)
        out.store_ref(vm::CellBuilder().store_zeroes(row.body).finalize());
    }
    trial = end_packing(d.limits, before, trial, out.size());
    expected = out.finalize();
  }
  Book after{};
  require(trial.code == row.expected && finish(before, d.ignore_errors, trial, after), "expected result");
#ifdef TOS_TEST_PLAIN_SEND
  using block::transaction::plain_layout;
  using block::transaction::plain_stop;
  auto actions = tx.compute_phase->actions;
  plain_stop = -1;
  plain_layout = -1;
#endif
  require(tx.prepare_action_phase(cfg) && tx.action_phase, "action");
  const auto& ap = *tx.action_phase;
  const auto result = answer(trial.code, d.ignore_errors);
  const bool sent = result == Code::sent;
  require(
      ap.result_code == (result == Code::skipped ? 0 : int(result)) && ap.success == (sent || result == Code::skipped),
      "status");
  auto same = [](const td::RefInt256& actual, Amount wanted) {
    if (actual.is_null())
      return false;
    auto a = convert(*actual);
    return a.valid && a.value == wanted;
  };
  require(same(tx.balance.tomis, after.balance) && same(ap.remaining_balance.tomis, after.balance), "balance");
  Amount total_action_fees{};
  require(checked_add(after.collected, after.fines, total_action_fees), "total action fee overflow");
  require(same(ap.total_fwd_fees, after.forwarding) && same(ap.total_action_fees, total_action_fees), "fees");
  require(same(ap.action_fine, after.fines) && same(ap.fail_action_fine, after.reserve), "fines");
  require(ap.tot_msg_bits == after.bits && ap.tot_msg_cells == after.cells && ap.skipped_actions == int(after.skipped),
          "counts");
  require(tx.end_lt == end_lt + sent && tx.out_msgs.size() == unsigned(sent) && ap.msgs_created == int(sent),
          "publication");
  if (sent)
    require(tx.out_msgs[0]->get_hash() == expected->get_hash(), "message");
#ifdef TOS_TEST_PLAIN_SEND
  int layout = retry_init ? 1 : (row.body && row.balance != 1 ? 2 : 0);
  require(plain_layout == layout, "unexpected path or layout");
  for (int stop : {6, 0, 1, 2, 5}) {
    if ((stop == 1 || stop == 2) && stop != layout)
      continue;
    block::Account copy(from, sender.cbits());
    require(copy.init_new(100), "copy");
    copy.balance.tomis = td::make_refint(row.balance);
    block::transaction::Transaction old(copy, block::transaction::Transaction::tr_ord, 1000, 100);
    old.compute_phase = std::make_unique<block::ComputePhase>();
    old.compute_phase->success = true;
    old.compute_phase->actions = actions;
    plain_stop = stop;
    plain_layout = -1;
    require(old.prepare_action_phase(cfg) && old.action_phase, "fallback action");
    const auto& saved = *old.action_phase;
    require(plain_layout == -1, "fallback plain_layout == -1");
    require(saved.result_code == ap.result_code, "fallback saved.result_code == ap.result_code");
    require(saved.success == ap.success, "fallback saved.success == ap.success");
    require(saved.valid == ap.valid, "fallback saved.valid == ap.valid");
    require(saved.no_funds == ap.no_funds, "fallback saved.no_funds == ap.no_funds");
    require(saved.bounce == ap.bounce, "fallback saved.bounce == ap.bounce");
    require(saved.need_bounce_on_fail == ap.need_bounce_on_fail,
            "fallback saved.need_bounce_on_fail == ap.need_bounce_on_fail");
    require(saved.skipped_actions == ap.skipped_actions, "fallback saved.skipped_actions == ap.skipped_actions");
    require(saved.msgs_created == ap.msgs_created, "fallback saved.msgs_created == ap.msgs_created");
    require(saved.tot_msg_cells == ap.tot_msg_cells, "fallback saved.tot_msg_cells == ap.tot_msg_cells");
    require(saved.tot_msg_bits == ap.tot_msg_bits, "fallback saved.tot_msg_bits == ap.tot_msg_bits");
    require(saved.end_lt == ap.end_lt, "fallback saved.end_lt == ap.end_lt");
    require(old.end_lt == tx.end_lt, "fallback old.end_lt == tx.end_lt");
    require(td::cmp(saved.action_fine, ap.action_fine) == 0, "fallback saved.action_fine == ap.action_fine");
    require(td::cmp(saved.fail_action_fine, ap.fail_action_fine) == 0,
            "fallback saved.fail_action_fine == ap.fail_action_fine");
    require(td::cmp(saved.total_action_fees, ap.total_action_fees) == 0,
            "fallback saved.total_action_fees == ap.total_action_fees");
    require(td::cmp(saved.total_fwd_fees, ap.total_fwd_fees) == 0,
            "fallback saved.total_fwd_fees == ap.total_fwd_fees");
    require(td::cmp(saved.remaining_balance.tomis, ap.remaining_balance.tomis) == 0,
            "fallback saved.remaining_balance.tomis == ap.remaining_balance.tomis");
    require(td::cmp(old.balance.tomis, tx.balance.tomis) == 0, "fallback old.balance.tomis == tx.balance.tomis");
    require(old.out_msgs.size() == tx.out_msgs.size(), "fallback old.out_msgs.size() == tx.out_msgs.size()");
    require((!sent || old.out_msgs[0]->get_hash() == tx.out_msgs[0]->get_hash()),
            "fallback (!sent || old.out_msgs[0]->get_hash()==tx.out_msgs[0]->get_hash())");
  }
  plain_stop = -1;
  if (index == 0) {
    for (auto bit : {64, 120, 121, 128}) {
      block::Account big(from, sender.cbits());
      require(big.init_new(100), "wide account");
      big.balance.tomis = td::zero_refint();
      big.balance.tomis.write().set_pow2(bit);
      big.balance.tomis += row.balance;
      block::transaction::Transaction wide(big, block::transaction::Transaction::tr_ord, 1000, 100);
      wide.compute_phase = std::make_unique<block::ComputePhase>();
      wide.compute_phase->success = true;
      wide.compute_phase->actions = actions;
      plain_layout = -1;
      require(wide.prepare_action_phase(cfg) && wide.action_phase && wide.action_phase->success, "wide action");
      require(plain_layout == (bit < 121 ? 0 : -1), "wide route");
      require(td::cmp(wide.balance.tomis, big.balance.tomis - value) == 0, "wide debit");
    }
  }
#endif
  // Keep the cross-client vector stream unchanged.
  if (row.init != Row::absent)
    return;
  auto digest = sent ? tx.out_msgs[0]->get_hash().to_hex() : "-";
  for (char& ch : digest)
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  std::cout << "SEND " << index << " " << unsigned(result) << " " << static_cast<unsigned long long>(after.balance)
            << " " << static_cast<unsigned long long>(after.fines) << " "
            << static_cast<unsigned long long>(after.collected) << " "
            << static_cast<unsigned long long>(after.forwarding) << " "
            << static_cast<unsigned long long>(after.reserve) << " " << ap.tot_msg_cells << " " << ap.tot_msg_bits
            << " " << digest << "\n";
}
}  // namespace

int main() {
  unsigned count = 0;
  for (int from : {-1, 0})
    for (int to : {-1, 0})
      for (auto price : {0ULL, 6553600000ULL})
        for (unsigned mode = 0; mode < 4; mode++)
          for (auto row : {Row{300000000, 0, 8192, 8192, Code::sent}, Row{300000000, 580, 8192, 8192, Code::sent},
                           Row{300000000, 580, 8192, 1, Code::too_much}, Row{1, 0, 8192, 8192, Code::unpaid},
                           Row{300000000, 580, 0, 8192, Code::too_big}, Row{1, 580, 0, 8192, Code::too_big}}) {
            try {
              exercise(count, from, to, mode, price, row);
              ++count;
            } catch (const std::exception& err) {
              std::cerr << "row " << count << " " << err.what() << "\n";
              return 1;
            }
          }
  for (unsigned mode = 0; mode < 4; ++mode) {
    for (auto row :
         {Row{300000000, 315, 3, 8192, Code::sent, Row::retry}, Row{300000000, 0, 2, 8192, Code::sent, Row::shared},
          Row{300000000, 0, 1, 8192, Code::too_big, Row::exhausted}}) {
      exercise(count, 0, 0, mode, 6553600000ULL, row);
    }
  }
  std::cout << "plain dispatch rows " << count << "\n";
  return count == 192 ? 0 : 1;
}
