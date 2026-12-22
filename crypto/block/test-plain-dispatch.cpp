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
  input.store_zeroes(1 + 4 + 4 + 64 + 32 + 1);
  if (row.balance == 1 && row.body) {
    input.store_long(1, 1).store_ref(vm::CellBuilder().store_zeroes(row.body).finalize());
  } else {
    input.store_zeroes(1 + row.body);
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
  if (row.body && row.balance != 1) {
    auto first = end_reading(d.prices, d.request, d.limits, allowed, {0, 0, 0});
    require(first.fits && first.code == Code::sent && 649 + row.body > 1023, "retry");
  }
  auto trial = end_reading(d.prices, d.request, d.limits, allowed, {unsigned(row.body != 0), row.body, 0});
  td::Ref<vm::Cell> expected;
  if (trial.code == Code::sent) {
    vm::CellBuilder out;
    out.store_long(4, 4);
    addr(out, from, sender);
    addr(out, to, recipient);
    coins(out, trial.net);
    out.store_zeroes(1 + 4);
    coins(out, trial.rest);
    out.store_long(end_lt, 64).store_long(100, 32).store_zeroes(1).store_long(row.body != 0, 1);
    if (row.body)
      out.store_ref(vm::CellBuilder().store_zeroes(row.body).finalize());
    trial = end_packing(d.limits, before, trial, out.size());
    expected = out.finalize();
  }
  Book after{};
  require(trial.code == row.expected && finish(before, d.ignore_errors, trial, after), "expected result");
  require(tx.prepare_action_phase(cfg) && tx.action_phase, "old action");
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
  std::cout << "plain dispatch rows " << count << "\n";
  return count == 192 ? 0 : 1;
}
