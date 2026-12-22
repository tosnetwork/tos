/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

// Holds the node's own fee functions to every row of formal/vectors/fees.txt, which the proved
// transfer rules print. The row formats are described in formal/lean/Vectors.lean.

#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "block/mc-config.h"
#include "block/transaction.h"
#include "common/refint.h"

#ifndef FEE_TABLE
#error "FEE_TABLE must name the table"
#endif

namespace {

using Numbers = std::vector<td::uint64>;

std::string text(const td::RefInt256& value) {
  return value.is_null() ? "null" : value->to_dec_string();
}

std::string forward(const Numbers& in) {
  block::MsgPrices prices(in[0], in[1], in[2], 0, static_cast<td::uint32>(in[3]), 0);
  auto fee = prices.compute_fwd_fees(in[4], in[5]);
  auto wide = prices.compute_fwd_fees256(in[4], in[5]);
  if (text(wide) != std::to_string(fee)) {
    return "two answers: " + std::to_string(fee) + " and " + text(wide);
  }
  auto first = prices.get_first_part(wide);
  if (text(first) != std::to_string(prices.get_first_part(fee))) {
    return "two first parts";
  }
  return std::to_string(fee) + " " + text(first);
}

std::string gas(const Numbers& in) {
  block::ComputePhaseConfig config;
  config.flat_gas_limit = in[0];
  config.flat_gas_price = in[1];
  config.gas_limit = config.special_gas_limit = 1000000;
  config.set_gas_price(in[2]);
  return text(config.compute_gas_price(in[3]));
}

std::string rent(const Numbers& in) {
  // Both chains, each with prices the other one must not take.
  std::string answer;
  for (bool masterchain : {false, true}) {
    auto bit = in[0], cell = in[1];
    block::StoragePrices prices = masterchain ? block::StoragePrices{0, bit + 1, cell + 1, bit, cell}
                                              : block::StoragePrices{0, bit, cell, bit + 1, cell + 1};
    block::StorageUsed used;
    used.cells = in[2];
    used.bits = in[3];
    auto now = static_cast<tos::UnixTime>(1 + in[4]);
    auto due = text(block::StoragePrices::compute_storage_fees(now, {prices}, used, 1, false, masterchain));
    if (masterchain && due != answer) {
      return "the chains differ: " + answer + " and " + due;
    }
    answer = due;
  }
  return answer;
}

struct Kind {
  std::size_t inputs;
  std::string (*compute)(const Numbers&);
  unsigned rows{0};
};

int check(const char* path) {
  std::map<std::string, Kind> kinds{{"forward", {6, forward}}, {"gas", {4, gas}}, {"rent", {5, rent}}};
  std::ifstream file(path);
  unsigned wrong = 0;
  std::string line;
  while (std::getline(file, line)) {
    auto colon = line.find(" : ");
    if (colon == std::string::npos) {
      throw std::runtime_error("not a row: " + line);
    }
    std::istringstream words(line.substr(0, colon));
    std::string name, word;
    words >> name;
    auto& kind = kinds.at(name);
    Numbers in;
    while (words >> word) {
      in.push_back(std::stoull(word));
    }
    if (in.size() != kind.inputs) {
      throw std::runtime_error("not a row: " + line);
    }
    ++kind.rows;
    auto got = kind.compute(in);
    if (got != line.substr(colon + 3)) {
      std::cerr << line << ", the node: " << got << "\n";
      ++wrong;
    }
  }
  for (const auto& [name, kind] : kinds) {
    if (!kind.rows) {
      throw std::runtime_error("no rows for " + name);
    }
    std::cout << name << ": " << kind.rows << " rows\n";
  }
  if (wrong) {
    std::cerr << wrong << " rows differ\n";
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

}  // namespace

int main() {
  try {
    return check(FEE_TABLE);
  } catch (const std::exception& error) {
    std::cerr << "fee table: " << error.what() << "\n";
    return EXIT_FAILURE;
  }
}
