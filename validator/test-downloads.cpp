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
#include <algorithm>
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
  // The same memory as that of the block. It must not be freed before this entry is.
  td::BufferSlice data;
  bool internal;
  td::uint64 number;
  double downloaded, stored;
};

std::mutex mutex;
std::map<BlockIdExt, Download> downloads;
std::size_t bytes = 0;
td::uint64 last_number = 0;

const char *file_name() {
  return std::getenv("TOS_TEST_INTERNAL_ANSWERS");
}

void forget(std::map<BlockIdExt, Download>::iterator it) {
  bytes -= it->second.data.size();
  downloads.erase(it);
}

}  // namespace

void note_downloaded_for_test(const BlockIdExt &id, bool internal, td::BufferSlice &data) {
  if (file_name() == nullptr) {
    return;
  }
  std::lock_guard lock{mutex};
  if (auto it = downloads.find(id); it != downloads.end()) {
    if (it->second.stored != 0) {
      // An earlier download is stored already. This one is not used.
      return;
    }
    forget(it);
  }
  if (data.empty() || data.size() > kMostDownloadedBytesForTest) {
    return;
  }
  while (downloads.size() >= kMostDownloadsForTest || bytes + data.size() > kMostDownloadedBytesForTest) {
    forget(std::min_element(downloads.begin(), downloads.end(),
                            [](const auto &a, const auto &b) { return a.second.number < b.second.number; }));
  }
  // Until now it may be a part of a larger answer, and that would be kept as a whole.
  data = data.copy();
  bytes += data.size();
  downloads.emplace(id, Download{data.clone(), internal, ++last_number, td::Clocks::system(), 0});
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
  if (it->second.data.as_slice().data() == data.data() && it->second.data.size() == data.size()) {
    it->second.stored = td::Clocks::system();
  } else {
    // The block came in another way.
    forget(it);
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
  forget(it);
}

}  // namespace tos::validator
