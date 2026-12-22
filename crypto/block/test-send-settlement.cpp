/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

// Holds block/send-settlement.h to every row of formal/vectors/settlement.txt, which the proved
// settlement prints, and checks where its range ends. The row format is described in
// formal/lean/Vectors.lean.

#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

#include "block/send-settlement.h"

#ifndef SETTLEMENT_TABLE
#error "SETTLEMENT_TABLE must name the table"
#endif

namespace {

using namespace block::settlement;

Amount number(const std::string& digits) {
  if (digits.empty()) {
    throw std::runtime_error("a number is missing");
  }
  Amount value = 0;
  for (char digit : digits) {
    if (digit < '0' || digit > '9' || value > (Amount{1} << 122) / 10) {
      throw std::runtime_error("not a number: " + digits);
    }
    value = value * 10 + static_cast<unsigned>(digit - '0');
  }
  return value;
}

std::string text(Amount value) {
  std::string digits;
  do {
    digits.insert(digits.begin(), static_cast<char>('0' + static_cast<int>(value % 10)));
    value /= 10;
  } while (value);
  return digits;
}

std::string text(const Trial& trial) {
  switch (trial.result) {
    case Result::sent:
      return "sent " + text(trial.debit) + " " + text(trial.net) + " " + text(trial.mine) + " " + text(trial.rest) +
             " " + text(trial.fine);
    case Result::unread:
      return "unread " + text(trial.fine);
    case Result::unpaid:
      return "unpaid " + text(trial.fine);
    case Result::overflow:
      return "overflow";
  }
  throw std::logic_error("an unknown result");
}

unsigned check_table(const char* path) {
  std::ifstream file(path);
  unsigned rows = 0;
  unsigned wrong = 0;
  std::string line;
  while (std::getline(file, line)) {
    std::istringstream words(line);
    auto next = [&] {
      std::string word;
      words >> word;
      return number(word);
    };
    auto small = [&] { return static_cast<std::uint64_t>(next()); };
    Prices prices{};
    prices.lump = small();
    prices.bit = small();
    prices.cell = small();
    prices.first_frac = static_cast<std::uint32_t>(small());
    Request request{};
    request.limit = small();
    request.balance = next();
    request.value = next();
    request.pay_fees = small() != 0;
    auto cells = small();
    auto bits = small();
    if (!in_range(prices, request) || bits > kMaxBits) {
      throw std::runtime_error("out of range: " + line);
    }
    auto allowed = allowance(prices, request);
    auto trial = settle(prices, request, allowed, cells, bits);
    auto got = text(allowed) + " " + text(trial);
    auto colon = line.find(" : ");
    if (colon == std::string::npos) {
      throw std::runtime_error("not a row: " + line);
    }
    if (got != line.substr(colon + 3)) {
      std::cerr << line << ", the node: " << got << "\n";
      ++wrong;
    }
    ++rows;
  }
  if (rows == 0) {
    throw std::runtime_error("no rows");
  }
  std::cout << "settlement: " << rows << " rows\n";
  return wrong;
}

// Each bound is outside the range and the amount below it is inside.
unsigned check_range() {
  const Prices top{(1ull << 62) - 1, (1ull << 48) - 1, (1ull << 48) - 1, 1u << 16};
  const Request most{(Amount{1} << 121) - 1, (Amount{1} << 120) - 1, true, 1ull << 13};
  unsigned wrong = !in_range(top, most);
  auto outside = [&](auto change) {
    auto prices = top;
    auto request = most;
    change(prices, request);
    wrong += in_range(prices, request);
  };
  outside([](Prices& p, Request&) { ++p.lump; });
  outside([](Prices& p, Request&) { ++p.bit; });
  outside([](Prices& p, Request&) { ++p.cell; });
  outside([](Prices& p, Request&) { ++p.first_frac; });
  outside([](Prices&, Request& r) { ++r.balance; });
  outside([](Prices&, Request& r) { ++r.value; });
  outside([](Prices&, Request& r) { ++r.limit; });
  if (wrong) {
    std::cerr << wrong << " bounds of the range are wrong\n";
  }
  return wrong;
}

// An amount that does not fit is reported.
unsigned check_overflow() {
  constexpr auto most = ~std::uint64_t{0};
  constexpr auto largest = ~Amount{0};
  const Prices high{most, most, most, 1u << 16};
  const Request request{largest, largest, true, most};
  unsigned wrong = 0;
  std::uint64_t fee = 0;
  wrong += forward_fee(high, most, most, fee);
  // The price is 2^128 and then one less: the sum wraps to nothing, or its rounding does.
  wrong += forward_fee(Prices{5, most, 145295143558111, 0}, 253921, most, fee);
  wrong += forward_fee(Prices{5, most, most, 0}, 2, most, fee);
  wrong += forward_fee(Prices{most, 1, 0, 0}, 0, 1, fee);
  wrong += !forward_fee(Prices{most, 0, 0, 0}, 0, 0, fee) || fee != most;
  wrong += settle(high, request, most, most, most).result != Result::overflow;
  wrong += settle_fee(request, 1, 0, 0).result != Result::overflow;
  wrong += settle_fee(request, 1, 2, 0).result != Result::overflow;
  wrong += settle_fee(request, 0, 0, 0).result != Result::sent;
  if (wrong) {
    std::cerr << wrong << " overflows are not refused\n";
  }
  return wrong;
}

}  // namespace

int main() {
  try {
    return check_table(SETTLEMENT_TABLE) + check_range() + check_overflow() ? EXIT_FAILURE : EXIT_SUCCESS;
  } catch (const std::exception& error) {
    std::cerr << "settlement: " << error.what() << "\n";
    return EXIT_FAILURE;
  }
}
