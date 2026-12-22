/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

// Holds block/send-settlement.h to every row of formal/vectors/settlement.txt, which the proved
// settlement prints, and of formal/vectors/attempts.txt, and checks where its range ends. The row format is described in
// formal/lean/Vectors.lean.

#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

#include "block/send-adapter.h"
#include "block/send-settlement.h"
#include "common/bigint.hpp"
#include "common/global-version.h"

static_assert(tos::SUPPORTED_VERSION == 17);

#ifndef SETTLEMENT_TABLE
#error "SETTLEMENT_TABLE must name the table"
#endif
#ifndef ATTEMPTS_TABLE
#error "ATTEMPTS_TABLE must name the table"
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

// One attempt from the plan to the book, as the send action is to call it.
std::string attempt(const Prices& prices, const Request& request, const Limits& limits, const Book& book,
                    const Seen& seen, std::uint64_t root_bits, bool ignore_errors) {
  auto ending = end_reading(prices, request, limits, allowance(prices, request), seen);
  ending = end_packing(limits, book, ending, root_bits);
  Book after{};
  if (!finish(book, ignore_errors, ending, after)) {
    return "overflow";
  }
  auto result = text(static_cast<unsigned>(answer(ending.code, ignore_errors)));
  for (auto amount : {after.balance, after.fines, after.collected, after.forwarding, after.reserve, after.cells,
                      after.bits, after.skipped, ending.net, ending.rest}) {
    result += " " + text(amount);
  }
  return result;
}

unsigned check_attempts(const char* path) {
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
    // The members of a braced list are read in order.
    const Prices prices{small(), small(), small(), static_cast<std::uint32_t>(small())};
    const auto limit = small();
    const Limits limits{small(), small(), small(), small()};
    const Book book{next(), next(), next(), next(), next(), next(), next(), next()};
    const auto value = next();
    const bool pay_fees = small() != 0;
    const bool ignore_errors = small() != 0;
    const Request request{book.balance, value, pay_fees, limit};
    const Seen seen{small(), small(), small()};
    const auto root_bits = small();
    if (!in_range(prices, request) || limits.bits > kMaxBits) {
      throw std::runtime_error("out of range: " + line);
    }
    auto got = attempt(prices, request, limits, book, seen, root_bits, ignore_errors);
    for (unsigned chain = 0; chain < 4; ++chain) {
      Prices outside{~std::uint64_t{0}, 0, 0, 0};
      Context c{17,
                unsigned(pay_fees) + 2U * unsigned(ignore_errors),
                1,
                true,
                true,
                false,
                true,
                true,
                false,
                false,
                bool(chain & 1),
                bool(chain & 2),
                chain ? prices : outside,
                chain ? outside : prices,
                limit,
                limits};
      auto d = dispatch(c, book, {true, book.balance}, {true, value});
      bool clean = !book.fines && !book.collected && !book.forwarding && !book.reserve && !book.cells && !book.bits &&
                   !book.skipped;
      if (d.admitted != clean ||
          (clean && attempt(d.prices, d.request, d.limits, book, seen, root_bits, d.ignore_errors) != got)) {
        throw std::runtime_error("adapter disagrees: " + line);
      }
    }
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
  std::cout << "attempts: " << rows << " rows\n";
  return wrong;
}

// Each bound is outside the range and the amount below it is inside.
unsigned check_range() {
  const Prices top{(1ull << 62) - 1, (1ull << 48) - 1, (1ull << 48) - 1, 1u << 16};
  const Request most{(Amount{1} << 121) - 1, (Amount{1} << 120) - 1, true, 1ull << 13};
  unsigned wrong = !in_range(top, most);
  // A full-width balance must not wrap before the limit check. A balance
  // just below the largest read cost still requires more than 32 bits.
  wrong += allowance(top, most) != most.limit;
  auto edge = most;
  edge.balance = wide_mul(most.limit, look_price(top)) - 1;
  wrong += allowance(top, edge) != most.limit - 1;
  ++edge.balance;
  wrong += allowance(top, edge) != most.limit;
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
  // From reading to the book: a fee that does not fit is never taken for a message that was sent.
  const Limits limits{most, most, most, most};
  const auto end = end_packing(limits, Book{}, end_reading(high, request, limits, most, {most, most, 0}), 0);
  Book after{};
  wrong += end.fits + finish(Book{largest, 0, 0, 0, 0, 0, 0, 0}, false, end, after);
  // Each amount alone, first in the message, then in a book that has no room for it.
  const Ending open{true, false, Code::sent, 1, 0, 1, 0, 1, 1, 1};
  auto packed = [&](auto change, std::uint64_t root_bits) {
    auto ending = open;
    Book book{};
    change(ending, book);
    return end_packing(limits, book, ending, root_bits).fits;
  };
  wrong += !packed([](Ending&, Book&) {}, 1);
  wrong += packed([](Ending& e, Book&) { e.fits = false; }, 1);
  wrong += packed([](Ending& e, Book&) { e.cells = largest; }, 0);
  wrong += packed([](Ending& e, Book&) { e.bits = largest; }, 1);
  wrong += packed([](Ending&, Book& b) { b.cells = largest; }, 0);
  wrong += packed([](Ending&, Book& b) { b.bits = largest; }, 0);
  // The book is changed in place. If it cannot be, it stays as it was.
  auto finished = [&](const Ending& ending, auto change) {
    Book book{1, 0, 0, 0, 0, 0, 0, 0};
    change(book);
    const Book before = book;
    const bool done = finish(book, true, ending, book);
    const bool same = book.balance == before.balance && book.fines == before.fines &&
                      book.collected == before.collected && book.forwarding == before.forwarding &&
                      book.reserve == before.reserve && book.cells == before.cells && book.bits == before.bits &&
                      book.skipped == before.skipped;
    wrong += done == same;
    return done;
  };
  auto sent = open;
  sent.packed = true;
  wrong += !finished(sent, [](Book&) {});
  wrong += finished(sent, [](Book& b) { b.balance = 0; });
  wrong += finished(sent, [](Book& b) { b.collected = largest; });
  wrong += finished(sent, [](Book& b) { b.forwarding = largest; });
  wrong += finished(sent, [](Book& b) { b.reserve = largest; });
  wrong += finished(sent, [](Book& b) { b.cells = largest; });
  wrong += finished(sent, [](Book& b) { b.bits = largest; });
  const auto refused = refusal(Code::unpaid, 1);
  wrong += !finished(refused, [](Book&) {});
  wrong += finished(refused, [](Book& b) { b.balance = 0; });
  wrong += finished(refused, [](Book& b) { b.fines = largest; });
  wrong += finished(refused, [](Book& b) { b.skipped = largest; });
  if (wrong) {
    std::cerr << wrong << " overflows are not refused, or change the book\n";
  }
  return wrong;
}

}  // namespace

int main() {
  td::BigInt256 n;
  if (convert(n).valid || convert(td::BigInt256(-1)).valid)
    return EXIT_FAILURE;
  for (int bit = 0; bit <= 256; ++bit) {
    n.set_pow2(bit);
    const auto v = convert(n);
    if (v.valid != (bit < 128) || (v.valid && v.value != (Amount{1} << bit))) {
      std::cerr << "wrong conversion at bit " << bit << "\n";
      return EXIT_FAILURE;
    }
  }
  try {
    return check_table(SETTLEMENT_TABLE) + check_attempts(ATTEMPTS_TABLE) + check_range() + check_overflow()
               ? EXIT_FAILURE
               : EXIT_SUCCESS;
  } catch (const std::exception& error) {
    std::cerr << "settlement: " << error.what() << "\n";
    return EXIT_FAILURE;
  }
}
