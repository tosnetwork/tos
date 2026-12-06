/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <algorithm>
#include <cstddef>
#include <map>
#include <string>

#include "td/utils/RateLimiterWindow.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/int_types.h"
#include "td/utils/misc.h"
#include "td/utils/port/IPAddress.h"

namespace tos {

// Sliding-window request budget keyed by source address.
//
// Kept free of any actor, socket or option dependency so the admission
// decision can be exercised on its own: a budget nothing can test is
// indistinguishable from one nothing consults.
//
// The table is keyed by remote input, so it carries its own ceiling.
// Reclaiming the least recently seen address means a caller actively
// spending its budget is never the one dropped, and rotating addresses
// cannot be used to clear a window that is already spent.
//
// `source_limits` replaces the default budget for the listed sources only,
// so an operator can give its own co-located consumers (an indexer on
// loopback, for example) more room without raising the ceiling every
// public address meets. Each admitted request occupies one window entry,
// so a budget is also a memory bound per source: an override costs memory
// for that one source, while raising the default would cost it for every
// tracked address.
class PerIpRateGate {
 public:
  PerIpRateGate(double window, td::uint64 limit, std::size_t max_sources,
                std::map<std::string, td::uint64> source_limits = {})
      : window_(window), limit_(limit), max_sources_(max_sources), source_limits_(std::move(source_limits)) {
  }

  // Returns false once `source` has spent its budget for the current
  // window. A window or default limit of zero disables the gate,
  // overrides included; an empty source has no remote caller to attribute
  // to and is always admitted.
  bool consume(const std::string &source, td::Timestamp now) {
    if (window_ <= 0.0 || limit_ == 0) {
      return true;
    }
    if (source.empty()) {
      return true;
    }

    auto it = budgets_.find(source);
    if (it == budgets_.end()) {
      if (max_sources_ > 0 && budgets_.size() >= max_sources_) {
        // Reclaim only a source whose window holds nothing: check(now,
        // limit) is true exactly when its full budget is available, so
        // dropping it and re-creating it later gives the same result.
        // Evicting a source that has spent budget would hand it a fresh
        // window, which is how rotating addresses could clear a spent one.
        // Among the reclaimable, take the least recently seen.
        auto victim = budgets_.end();
        for (auto cand = budgets_.begin(); cand != budgets_.end(); ++cand) {
          if (!cand->second.window.check(now, static_cast<size_t>(cand->second.limit))) {
            continue;  // still holds spent budget -- must not be reset
          }
          if (victim == budgets_.end() || cand->second.last_seen.at() < victim->second.last_seen.at()) {
            victim = cand;
          }
        }
        if (victim == budgets_.end()) {
          // Every tracked source still has budget in flight. Refuse the
          // newcomer rather than reset a valid window.
          return false;
        }
        budgets_.erase(victim);
      }
      Budget budget;
      budget.limit = limit_for(source);
      budget.window = td::RateLimiterWindow{window_, static_cast<size_t>(budget.limit)};
      it = budgets_.emplace(source, std::move(budget)).first;
    }

    it->second.last_seen = now;
    if (!it->second.window.check(now, 1)) {
      return false;
    }
    it->second.window.insert(now, 1);
    return true;
  }

  std::size_t tracked_sources() const {
    return budgets_.size();
  }

  // The budget `source` receives for one window. Overrides are stored in
  // canonical form; a source named by a trusted proxy header keeps the
  // proxy's spelling (an expanded or upper-case IPv6 address, say), so a
  // miss is retried under the canonical form of that address. This runs
  // only when a source is first tracked, not on every request.
  td::uint64 limit_for(const std::string &source) const {
    auto it = source_limits_.find(source);
    if (it != source_limits_.end()) {
      return it->second;
    }
    if (source_limits_.empty()) {
      return limit_;
    }
    auto r_ip = td::IPAddress::get_ip_address(td::CSlice(source));
    if (r_ip.is_error()) {
      return limit_;
    }
    it = source_limits_.find(r_ip.ok().get_ip_str().str());
    return it == source_limits_.end() ? limit_ : it->second;
  }

 private:
  struct Budget {
    td::RateLimiterWindow window;
    td::uint64 limit = 0;
    td::Timestamp last_seen;
  };

  double window_;
  td::uint64 limit_;
  std::size_t max_sources_;
  std::map<std::string, td::uint64> source_limits_;
  std::map<std::string, Budget> budgets_;
};

// Bounds on operator-supplied per-source budgets. A window holds at most one
// 16-byte entry per admitted request (requests at the same instant share
// one), in each of the two gates, so the request ceiling caps the entries a
// single override can pin, and the list ceiling caps how many such sources
// there can be: at most 16 x 100000 x 2 entries, 51.2 MB of entry payload
// before container and allocator overhead, independent of public traffic.
constexpr std::size_t kMaxSourceBudgets = 16;
constexpr td::uint64 kMaxSourceBudgetRequests = 100000;

// Parses one `<ip>=<requests>` operator argument and records it in
// `budgets`. The address must be a numeric IPv4 or IPv6 address; it is
// stored in the canonical text form the HTTP layer reports for a TCP peer,
// so `0x7f.0.0.1` or an uncompressed IPv6 spelling still matches the
// connections it names. The split is on the last '=' because an IPv6
// address never contains one.
//
// Only hex digits, '.', ':' and the IPv4 'x' prefix may appear in the
// address: the system parser accepts a valid address followed by spaces and
// anything at all, which would let a malformed argument install a budget.
//
// Refuses: a missing '=', an empty or non-numeric address, a request count
// that is not an integer in [1, kMaxSourceBudgetRequests], an address
// already listed (in any spelling), and a list already holding
// kMaxSourceBudgets entries. On refusal `budgets` is left unchanged.
inline td::Status add_source_budget(std::map<std::string, td::uint64> &budgets, td::Slice arg) {
  auto eq = arg.rfind('=');
  if (eq == static_cast<size_t>(-1)) {
    return td::Status::Error("expected <ip>=<requests>");
  }
  auto ip_text = arg.substr(0, eq).str();
  auto count_text = arg.substr(eq + 1);
  if (ip_text.empty()) {
    return td::Status::Error("source address must not be empty");
  }
  for (char c : ip_text) {
    bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!hex && c != '.' && c != ':' && c != 'x' && c != 'X') {
      return td::Status::Error(PSLICE() << "source address is not a numeric IP address: " << ip_text);
    }
  }
  auto r_ip = td::IPAddress::get_ip_address(td::CSlice(ip_text));
  if (r_ip.is_error()) {
    return td::Status::Error(PSLICE() << "source address is not a numeric IP address: " << ip_text);
  }
  auto canonical = r_ip.ok().get_ip_str().str();
  auto r_count = td::to_integer_safe<td::uint64>(count_text);
  if (r_count.is_error()) {
    return td::Status::Error(PSLICE() << "request count is not a non-negative integer: " << count_text);
  }
  auto count = r_count.move_as_ok();
  if (count == 0 || count > kMaxSourceBudgetRequests) {
    return td::Status::Error(PSLICE() << "request count must be between 1 and " << kMaxSourceBudgetRequests);
  }
  if (budgets.count(canonical) != 0) {
    return td::Status::Error(PSLICE() << "source address listed twice: " << canonical);
  }
  if (budgets.size() >= kMaxSourceBudgets) {
    return td::Status::Error(PSLICE() << "at most " << kMaxSourceBudgets << " source budgets may be set");
  }
  budgets.emplace(std::move(canonical), count);
  return td::Status::OK();
}

}  // namespace tos
