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
// What a test build writes down about the blocks that a node applied from its own downloads.

#include <cstdlib>
#include <string>
#include <vector>

#include "td/utils/buffer.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "validator/test-downloads.h"

namespace {

using namespace tos;
using namespace tos::validator;

BlockIdExt block(td::uint32 seqno) {
  return BlockIdExt{masterchainId, shardIdAll, seqno, RootHash::zero(), FileHash::zero()};
}

class Noted {
 public:
  Noted() : directory_(td::mkdtemp(td::get_temporary_dir(), "noted-downloads").move_as_ok()) {
    ::setenv("TOS_TEST_INTERNAL_ANSWERS", file().c_str(), 1);
  }
  ~Noted() {
    ::unsetenv("TOS_TEST_INTERNAL_ANSWERS");
    td::rmrf(directory_).ignore();
  }
  // Everything that was written so far.
  std::string text() const {
    auto R = td::read_file_str(file() + ".applied");
    return R.is_ok() ? R.move_as_ok() : "";
  }
  bool has(td::uint32 seqno, const char *route) const {
    return text().find("\"block\":\"" + block(seqno).to_str() + "\",\"route\":\"" + route + "\"") != std::string::npos;
  }

 private:
  std::string file() const {
    return directory_ + "/answers";
  }
  std::string directory_;
};

// Large enough to get memory of its own.
constexpr std::size_t k_size = 1 << 20;

td::BufferSlice bytes_of_block() {
  return td::BufferSlice{std::string(k_size, 'x')};
}

void store_and_apply(td::uint32 seqno, const td::BufferSlice &data) {
  note_storing_for_test(block(seqno), data.as_slice());
  note_applied_for_test(block(seqno));
}

}  // namespace

TEST(NotedDownloads, applied_with_the_downloaded_bytes) {
  Noted noted;
  for (bool internal : {true, false}) {
    td::uint32 seqno = internal ? 1 : 2;
    auto data = bytes_of_block();
    note_downloaded_for_test(block(seqno), internal, data);
    ASSERT_EQ(std::string(k_size, 'x'), data.as_slice().str());
    // As the node does it, the block is stored from another reference to the same buffer.
    auto same = data.clone();
    store_and_apply(seqno, same);
    ASSERT_TRUE(noted.has(seqno, internal ? "internal" : "public"));
  }
}

TEST(NotedDownloads, a_broadcast_at_the_address_of_a_released_download) {
  Noted noted;
  auto data = bytes_of_block();
  note_downloaded_for_test(block(10), true, data);
  const auto *address = data.as_slice().data();
  // The node drops the result. Then the same block comes in a broadcast.
  data = td::BufferSlice{};
  std::vector<td::BufferSlice> broadcasts;
  for (int i = 0; i < 64; i++) {
    broadcasts.push_back(bytes_of_block());
    if (broadcasts.back().as_slice().data() == address) {
      break;
    }
  }
  // The memory of the download is not given to anybody else while it is still compared with.
  ASSERT_TRUE(broadcasts.back().as_slice().data() != address);
  store_and_apply(10, broadcasts.back());
  ASSERT_TRUE(noted.text().empty());
}

TEST(NotedDownloads, the_same_bytes_from_elsewhere) {
  Noted noted;
  auto data = bytes_of_block();
  note_downloaded_for_test(block(20), true, data);
  auto broadcast = bytes_of_block();
  store_and_apply(20, broadcast);
  // Neither does the download count when it is seen again after that.
  store_and_apply(20, data);
  ASSERT_TRUE(noted.text().empty());
}

TEST(NotedDownloads, a_download_that_was_given_up_is_not_known) {
  Noted noted;
  std::vector<td::BufferSlice> all;
  const auto most = static_cast<td::uint32>(kMostDownloadedBytesForTest / k_size);
  for (td::uint32 i = 0; i <= most; i++) {
    all.push_back(bytes_of_block());
    note_downloaded_for_test(block(100 + i), true, all.back());
  }
  store_and_apply(100, all.front());
  ASSERT_TRUE(noted.text().empty());
  store_and_apply(101, all[1]);
  ASSERT_TRUE(noted.has(101, "internal"));

  // The same for their number.
  all.clear();
  const auto count = static_cast<td::uint32>(kMostDownloadsForTest);
  for (td::uint32 i = 0; i <= count; i++) {
    all.emplace_back(td::Slice{"small"});
    note_downloaded_for_test(block(1000 + i), false, all.back());
  }
  store_and_apply(1000, all.front());
  ASSERT_TRUE(!noted.has(1000, "public"));
  store_and_apply(1000 + count, all.back());
  ASSERT_TRUE(noted.has(1000 + count, "public"));

  // One that is larger than everything that may be kept pushes nothing out and is not known.
  td::BufferSlice large{kMostDownloadedBytesForTest + 1};
  note_downloaded_for_test(block(3000), true, large);
  store_and_apply(3000, large);
  ASSERT_TRUE(!noted.has(3000, "internal"));
  store_and_apply(1001, all[1]);
  ASSERT_TRUE(noted.has(1001, "public"));
}
