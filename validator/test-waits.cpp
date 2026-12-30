/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cstdlib>

#include "td/utils/format.h"
#include "td/utils/logging.h"
#include "td/utils/misc.h"

#include "test-waits.h"

namespace tos {

namespace {

struct Limits {
  int least;
  int most;  // the usual wait
};

const std::map<std::string, Limits> &known_waits() {
  static const std::map<std::string, Limits> waits{
      // How long everything has to hold before the node leaves the public network.
      {"settle", {1, 600}},
      // How long before the end of its term the node returns.
      {"before_end", {1, 600}},
      // How long it stays public after a lag.
      {"hold", {1, 6 * 3600}},
      // How long the DHT keeps the address of a node. It is announced again at least twice in that time.
      {"record", {60, 3600}},
  };
  return waits;
}

td::Result<std::map<std::string, double>> waits_in_force() {
  const char *text = std::getenv("TOS_TEST_ISOLATION_WAITS");
  if (text == nullptr) {
    return std::map<std::string, double>{};
  }
  return parse_test_waits(td::CSlice(text));
}

}  // namespace

td::Result<std::map<std::string, double>> parse_test_waits(td::Slice text) {
  std::map<std::string, double> result;
  for (auto item : td::full_split(text, ',')) {
    auto [name, value] = td::split(item, '=');
    auto known = known_waits().find(name.str());
    if (known == known_waits().end()) {
      return td::Status::Error(PSLICE() << "unknown wait `" << name << "`");
    }
    auto limits = known->second;
    auto seconds = td::to_integer_safe<int>(value);
    if (seconds.is_error() || seconds.ok() < limits.least || seconds.ok() > limits.most) {
      return td::Status::Error(PSLICE() << "`" << name << "` has to be a whole number of seconds from " << limits.least
                                        << " to " << limits.most << ", not `" << value << "`");
    }
    if (!result.emplace(name.str(), seconds.ok()).second) {
      return td::Status::Error(PSLICE() << "`" << name << "` is set twice");
    }
  }
  for (const auto &[name, _] : known_waits()) {
    if (!result.contains(name)) {
      return td::Status::Error(PSLICE() << "`" << name << "` is missing");
    }
  }
  return result;
}

td::Status check_test_waits() {
  TRY_RESULT_PREFIX(waits, waits_in_force(), "TOS_TEST_ISOLATION_WAITS: ");
  std::string text;
  for (const auto &[name, limits] : known_waits()) {
    auto set = waits.find(name);
    text += PSTRING() << " " << name << "=" << (set == waits.end() ? limits.most : static_cast<int>(set->second));
  }
  LOG(WARNING) << "Waits of this test build, in seconds:" << text;
  return td::Status::OK();
}

double test_wait(td::Slice name, double usual) {
  LOG_CHECK(known_waits().contains(name.str())) << name;
  auto waits = waits_in_force();
  LOG_CHECK(waits.is_ok()) << waits.error();
  auto set = waits.ok().find(name.str());
  return set == waits.ok().end() ? usual : set->second;
}

}  // namespace tos
