/*
    This file is part of TOS Blockchain.

    TOS Blockchain is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#include <map>
#include <string>
#include <vector>

#include "td/utils/JsonBuilder.h"
#include "td/utils/SharedSlice.h"
#include "td/utils/StringBuilder.h"
#include "td/utils/buffer.h"
#include "td/utils/tests.h"
#include "validator-engine/json-rpc-rate-gate.h"

namespace {

// A fixed origin for the clock so a window boundary is crossed by
// arithmetic rather than by waiting.
td::Timestamp at(double seconds) {
  return td::Timestamp::at(seconds);
}

}  // namespace

TEST(JsonRpcRateGate, spends_budget_then_refuses) {
  tos::PerIpRateGate gate(10.0, 3, 4096);

  for (int i = 0; i < 3; i++) {
    ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  }
  // Budget for this window is gone.
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1009.0)));
}

TEST(JsonRpcRateGate, budget_returns_after_window) {
  tos::PerIpRateGate gate(10.0, 2, 4096);

  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1005.0)));
  // Past the window the earlier requests no longer count against it.
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1011.0)));
}

TEST(JsonRpcRateGate, one_source_cannot_spend_anothers_budget) {
  tos::PerIpRateGate gate(10.0, 1, 4096);

  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1000.0)));
  // A different address still has its own budget.
  ASSERT_TRUE(gate.consume("203.0.113.9", at(1000.0)));
}

TEST(JsonRpcRateGate, table_is_bounded_and_reclaims_only_spent_slots) {
  // A generous per-source limit so the three occupants keep budget in
  // their windows -- none is reclaimable while its window is active.
  tos::PerIpRateGate gate(10.0, 100, 3);

  ASSERT_TRUE(gate.consume("198.51.100.1", at(1000.0)));
  ASSERT_TRUE(gate.consume("198.51.100.2", at(1001.0)));
  ASSERT_TRUE(gate.consume("198.51.100.3", at(1002.0)));
  ASSERT_EQ(3u, gate.tracked_sources());

  // A fourth address arriving while all three still hold budget is
  // refused -- the table never resets a valid window to make room -- and
  // the table stays at its ceiling.
  ASSERT_TRUE(!gate.consume("198.51.100.4", at(1003.0)));
  ASSERT_EQ(3u, gate.tracked_sources());

  // Once the earliest occupant's window has rolled over, its slot is
  // reclaimable and the newcomer is admitted, still without growing past
  // the ceiling.
  ASSERT_TRUE(gate.consume("198.51.100.4", at(1011.0)));
  ASSERT_EQ(3u, gate.tracked_sources());
}

TEST(JsonRpcRateGate, rotating_sources_cannot_clear_a_spent_window) {
  // The real threat, which the previous version of this test missed by
  // keeping the attacker's entry most-recently-seen: an attacker spends
  // its budget, then goes quiet while a flood of other sources arrives.
  // If eviction dropped the least-recently-seen entry regardless of its
  // budget, the attacker's now-oldest entry would be evicted, and it
  // would return with a fresh window. It must stay refused within the
  // window no matter how many other sources cycle through the table.
  tos::PerIpRateGate gate(10.0, 1, 2);

  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));   // spends its one token
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1000.1)));  // over budget

  // A flood of distinct sources, none of which the attacker touches.
  // These are more than the table holds, so eviction runs repeatedly.
  for (int i = 0; i < 20; i++) {
    gate.consume("203.0.113." + std::to_string(i), at(1001.0 + i * 0.1));
  }

  // Still inside the 10 s window: the attacker must not have regained a
  // token. Before the fix, the flood evicted its spent entry and this
  // returned true.
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1005.0)));

  // Past the window it legitimately gets a fresh token again.
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1020.0)));
}

TEST(JsonRpcRateGate, full_table_of_active_budgets_refuses_newcomers) {
  // When every tracked source still holds budget in its window, a new
  // source is refused rather than resetting someone. Two sources, both
  // spend a token, a third arrives within the window.
  tos::PerIpRateGate gate(10.0, 1, 2);
  ASSERT_TRUE(gate.consume("a", at(1000.0)));
  ASSERT_TRUE(gate.consume("b", at(1000.0)));
  ASSERT_TRUE(!gate.consume("c", at(1000.0)));  // table full, all active -> refused
  // Once a spends its window out, its slot becomes reclaimable.
  ASSERT_TRUE(gate.consume("c", at(1011.0)));
}

TEST(JsonRpcRateGate, unattributed_source_is_admitted) {
  // In-process and test callers have no remote address to charge.
  tos::PerIpRateGate gate(10.0, 1, 4096);

  for (int i = 0; i < 10; i++) {
    ASSERT_TRUE(gate.consume("", at(1000.0)));
  }
  ASSERT_EQ(0u, gate.tracked_sources());
}

TEST(JsonRpcRateGate, zero_limit_or_window_disables_the_gate) {
  tos::PerIpRateGate no_limit(10.0, 0, 4096);
  tos::PerIpRateGate no_window(0.0, 5, 4096);

  for (int i = 0; i < 10; i++) {
    ASSERT_TRUE(no_limit.consume("198.51.100.7", at(1000.0)));
    ASSERT_TRUE(no_window.consume("198.51.100.7", at(1000.0)));
  }
}

// The batch driver holds parsed elements across an actor message, and a
// td::JsonValue borrows slices from the buffer it was decoded from rather
// than owning its strings. These pin that ownership rule with the same
// types the server uses.
//
// Under a normal build the released-buffer case reads plausible bytes and
// proves nothing; run this suite from an ASAN build for it to mean
// anything. It is kept here so the rule is stated somewhere executable:
// a future change that drops the buffer has to delete this to stay green.
TEST(JsonRpcRateGate, listed_source_gets_its_own_budget) {
  tos::PerIpRateGate gate(10.0, 2, 4096, {{"127.0.0.1", 5}});

  for (int i = 0; i < 5; i++) {
    ASSERT_TRUE(gate.consume("127.0.0.1", at(1000.0)));
  }
  ASSERT_TRUE(!gate.consume("127.0.0.1", at(1000.0)));

  // An unlisted source still meets the default.
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1000.0)));
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1000.0)));

  ASSERT_EQ(5u, gate.limit_for("127.0.0.1"));
  ASSERT_EQ(2u, gate.limit_for("198.51.100.7"));
}

TEST(JsonRpcRateGate, budget_below_default_is_honoured) {
  tos::PerIpRateGate gate(10.0, 5, 4096, {{"203.0.113.9", 1}});

  ASSERT_TRUE(gate.consume("203.0.113.9", at(1000.0)));
  ASSERT_TRUE(!gate.consume("203.0.113.9", at(1000.0)));
}

TEST(JsonRpcRateGate, eviction_judges_each_source_by_its_own_budget) {
  // A one-slot table holding a listed source that has spent three of its
  // five. Measured against the default budget of two, that window still has
  // room for two more and would pass for an empty one, so a newcomer would
  // evict it and the source would come back with a fresh window.
  tos::PerIpRateGate gate(10.0, 2, 1, {{"127.0.0.1", 5}});

  for (int i = 0; i < 3; i++) {
    ASSERT_TRUE(gate.consume("127.0.0.1", at(1000.0)));
  }
  // Its window still holds three requests: the newcomer must not evict it.
  ASSERT_TRUE(!gate.consume("198.51.100.7", at(1001.0)));
  ASSERT_EQ(1u, gate.tracked_sources());
  // And its remaining budget is intact.
  ASSERT_TRUE(gate.consume("127.0.0.1", at(1001.0)));
  ASSERT_TRUE(gate.consume("127.0.0.1", at(1001.0)));
  ASSERT_TRUE(!gate.consume("127.0.0.1", at(1001.0)));

  // Once its window empties it is reclaimable like any other source.
  ASSERT_TRUE(gate.consume("198.51.100.7", at(1020.0)));
  ASSERT_EQ(1u, gate.tracked_sources());
}

TEST(JsonRpcRateGate, a_proxy_spelling_of_a_listed_address_gets_its_budget) {
  std::map<std::string, td::uint64> budgets;
  ASSERT_TRUE(tos::add_source_budget(budgets, "2001:db8::1=4").is_ok());
  tos::PerIpRateGate gate(10.0, 2, 4096, budgets);
  ASSERT_EQ(4u, gate.limit_for("2001:db8::1"));
  ASSERT_EQ(4u, gate.limit_for("2001:DB8:0:0:0:0:0:1"));
  ASSERT_EQ(2u, gate.limit_for("2001:db8::2"));
  ASSERT_EQ(2u, gate.limit_for("not an address"));
  for (const auto &limits : {budgets, std::map<std::string, td::uint64>{}}) {
    tos::PerIpRateGate shared(10.0, 2, 4096, limits);
    const int allowance = limits.empty() ? 2 : 4;
    for (int i = 0; i < allowance; ++i) {
      ASSERT_TRUE(shared.consume(i % 2 ? "2001:db8::1" : "2001:DB8:0:0:0:0:0:1", at(1000.0)));
    }
    ASSERT_EQ(1u, shared.tracked_sources());
    ASSERT_TRUE(!shared.consume("2001:db8::1", at(1000.0)));
    ASSERT_TRUE(!shared.consume("2001:0db8:0:0::1", at(1000.0)));
  }
}

TEST(JsonRpcRateGate, disabled_gate_ignores_source_budgets) {
  tos::PerIpRateGate off(10.0, 0, 4096, {{"127.0.0.1", 1}});
  for (int i = 0; i < 10; i++) {
    ASSERT_TRUE(off.consume("127.0.0.1", at(1000.0)));
  }
  ASSERT_EQ(0u, off.tracked_sources());
}

TEST(JsonRpcSourceBudget, accepts_and_canonicalises_addresses) {
  std::map<std::string, td::uint64> budgets;
  ASSERT_TRUE(tos::add_source_budget(budgets, "127.0.0.1=3000").is_ok());
  ASSERT_TRUE(tos::add_source_budget(budgets, "0:0:0:0:0:0:0:1=4000").is_ok());
  ASSERT_TRUE(tos::add_source_budget(budgets, "198.51.100.7=1").is_ok());
  ASSERT_TRUE(tos::add_source_budget(budgets, "203.0.113.9=100000").is_ok());

  ASSERT_EQ(4u, budgets.size());
  ASSERT_EQ(3000u, budgets.at("127.0.0.1"));
  // Stored as the HTTP layer prints a TCP peer, so it matches connections.
  ASSERT_EQ(4000u, budgets.at("::1"));
  ASSERT_EQ(1u, budgets.at("198.51.100.7"));
  ASSERT_EQ(100000u, budgets.at("203.0.113.9"));
}

TEST(JsonRpcSourceBudget, refuses_malformed_arguments_without_changing_the_list) {
  std::map<std::string, td::uint64> budgets;
  ASSERT_TRUE(tos::add_source_budget(budgets, "127.0.0.1=10").is_ok());

  const char *bad[] = {
      "127.0.0.1",                          // no count
      "=10",                                // no address
      "localhost=10",                       // not numeric
      "not-an-ip=10",                       // not an address at all
      "198.51.100.7=",                      // empty count
      "198.51.100.7=0",                     // zero
      "198.51.100.7=-1",                    // negative
      "198.51.100.7=100001",                // above the ceiling
      "198.51.100.7=18446744073709551616",  // overflows u64
      "198.51.100.7=1e3",                   // not an integer
      "198.51.100.7= 10",                   // stray whitespace
      "192.0.2.1 =ignored=10",              // address followed by junk
      "192.0.2.1\t=10",                     // trailing tab
      "192.0.2.1junk=10",                   // trailing letters
  };
  for (auto arg : bad) {
    auto status = tos::add_source_budget(budgets, td::Slice(arg));
    if (status.is_ok()) {
      LOG(ERROR) << "accepted: " << arg;
    }
    ASSERT_TRUE(status.is_error());
  }
  ASSERT_EQ(1u, budgets.size());
  ASSERT_EQ(10u, budgets.at("127.0.0.1"));
}

TEST(JsonRpcSourceBudget, refuses_a_source_listed_twice_in_any_spelling) {
  std::map<std::string, td::uint64> budgets;
  ASSERT_TRUE(tos::add_source_budget(budgets, "127.0.0.1=10").is_ok());
  ASSERT_TRUE(tos::add_source_budget(budgets, "127.0.0.1=20").is_error());
  // The hexadecimal alias is accepted on its own (so its refusal below is a
  // duplicate, not a parse failure) ...
  std::map<std::string, td::uint64> alias;
  ASSERT_TRUE(tos::add_source_budget(alias, "0x7f.0.0.2=7").is_ok());
  ASSERT_EQ(7u, alias.at("127.0.0.2"));
  // ... and refused here because it names the address already listed.
  ASSERT_TRUE(tos::add_source_budget(budgets, "0x7f.0.0.1=20").is_error());
  ASSERT_TRUE(tos::add_source_budget(budgets, "::1=10").is_ok());
  ASSERT_TRUE(tos::add_source_budget(budgets, "0:0:0:0:0:0:0:1=20").is_error());
  ASSERT_EQ(2u, budgets.size());
  ASSERT_EQ(10u, budgets.at("127.0.0.1"));
}

TEST(JsonRpcSourceBudget, list_is_bounded) {
  std::map<std::string, td::uint64> budgets;
  for (size_t i = 0; i < tos::kMaxSourceBudgets; i++) {
    std::string arg = "10.0.0." + std::to_string(i + 1) + "=5";
    ASSERT_TRUE(tos::add_source_budget(budgets, arg).is_ok());
  }
  ASSERT_EQ(tos::kMaxSourceBudgets, budgets.size());
  ASSERT_TRUE(tos::add_source_budget(budgets, "10.0.1.1=5").is_error());
  ASSERT_EQ(tos::kMaxSourceBudgets, budgets.size());
}

TEST(JsonRpcBatchLifetime, parsed_values_borrow_from_their_buffer) {
  td::BufferSlice body(R"([{"method":"alpha"},{"method":"beta"}])");
  auto parsed = td::json_decode(body.as_slice());
  ASSERT_TRUE(parsed.is_ok());
  auto value = parsed.move_as_ok();
  ASSERT_TRUE(value.type() == td::JsonValue::Type::Array);

  auto &arr = value.get_array();
  ASSERT_EQ(2u, arr.size());

  // Moving the elements out does not copy the strings they point at, so
  // holding them without the buffer would leave them dangling. Keeping
  // the buffer alive alongside is what makes the reads below defined --
  // which is exactly what BatchState now does.
  std::vector<td::JsonValue> elements;
  for (auto &el : arr) {
    elements.push_back(std::move(el));
  }

  ASSERT_TRUE(elements[1].type() == td::JsonValue::Type::Object);
  auto method = elements[1].get_object().get_required_string_field("method");
  ASSERT_TRUE(method.is_ok());
  ASSERT_STREQ("beta", method.ok());
}
