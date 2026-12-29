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
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <string>

#include "td/utils/logging.h"
#include "td/utils/port/Clocks.h"

#include "test-downloads.h"

namespace tos::validator {

namespace {

struct Download {
  // Copies of a buffer share its memory, so the address says whether it is the same one.
  const char *data;
  bool internal;
  double downloaded, stored;
};

// What is forgotten here is missing in the file, and the test then decides nothing.
constexpr std::size_t kMostDownloads = 4096;

std::mutex mutex;
std::map<td::Bits256, bool> routes;
std::map<BlockIdExt, Download> downloads;

const char *file_name() {
  return std::getenv("TOS_TEST_INTERNAL_ANSWERS");
}

}  // namespace

void note_download_route_for_test(td::Bits256 overlay_id, bool internal) {
  if (file_name() == nullptr) {
    return;
  }
  std::lock_guard lock{mutex};
  routes[overlay_id] = internal;
}

void note_downloaded_for_test(const BlockIdExt &id, td::Bits256 overlay_id, td::Slice data) {
  if (file_name() == nullptr) {
    return;
  }
  std::lock_guard lock{mutex};
  auto route = routes.find(overlay_id);
  if (route == routes.end()) {
    return;
  }
  if (auto it = downloads.find(id); it != downloads.end() && it->second.stored != 0) {
    // An earlier download is stored already. This one is not used.
    return;
  }
  if (downloads.size() >= kMostDownloads) {
    downloads.clear();
  }
  downloads[id] = Download{data.data(), route->second, td::Clocks::system(), 0};
}

void note_storing_for_test(const BlockIdExt &id, td::Slice data) {
  if (file_name() == nullptr) {
    return;
  }
  std::lock_guard lock{mutex};
  auto it = downloads.find(id);
  if (it == downloads.end()) {
    return;
  }
  if (it->second.data == data.data()) {
    it->second.stored = td::Clocks::system();
  } else {
    // The block came in another way.
    downloads.erase(it);
  }
}

void note_applied_for_test(const BlockIdExt &id) {
  const char *file = file_name();
  if (file == nullptr) {
    return;
  }
  std::lock_guard lock{mutex};
  auto it = downloads.find(id);
  if (it == downloads.end()) {
    return;
  }
  if (it->second.stored != 0) {
    std::ofstream log(std::string{file} + ".applied", std::ios::app);
    log << "{\"block\":\"" << id.to_str() << "\",\"route\":\"" << (it->second.internal ? "internal" : "public")
        << "\",\"downloaded\":" << std::to_string(it->second.downloaded)
        << ",\"stored\":" << std::to_string(it->second.stored)
        << ",\"applied\":" << std::to_string(td::Clocks::system()) << "}\n"
        << std::flush;
    LOG_IF(ERROR, !log) << "Downloads of a test: cannot write what was applied";
  }
  downloads.erase(it);
}

}  // namespace tos::validator
