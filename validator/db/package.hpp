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

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <limits>

#include "td/actor/actor.h"
#include "td/utils/buffer.h"
#include "td/utils/port/FileFd.h"

namespace tos {

class Package {
 public:
  static td::Result<Package> open(std::string path, bool read_only = false, bool create = false);

  Package(td::FileFd fd);
  Package(Package &&p) = default;
  ~Package();

  td::Status truncate(td::uint64 size);

  td::uint64 append(std::string filename, td::Slice data, bool sync = true);
  // Flush the file if this object changed it since its last sync. A package
  // that was only read is not flushed.
  void sync();
  // Flush the file even if this object did not change it: an earlier process
  // may have written to it and died before its sync.
  void sync_existing();
  td::uint64 size() const;
  // Read the entry at `offset`. An entry whose data is larger than
  // `data_limit` is refused with kFileOverReadLimit after reading only its
  // header, before the data is allocated.
  td::Result<std::pair<std::string, td::BufferSlice>> read(
      td::uint64 offset, td::uint32 data_limit = std::numeric_limits<td::uint32>::max()) const;

  td::Result<td::uint64> advance(td::uint64 offset);
  td::Status iterate(std::function<bool(std::string, td::BufferSlice, td::uint64)> func);

  td::FileFd &fd() {
    return fd_;
  }

 private:
  td::FileFd fd_;
  // Set by every change made through this object (header, append, truncate),
  // cleared by a successful sync. Changes come from one actor at a time: the
  // slice before the writer exists, then the writer. Readers do not touch it.
  bool dirty_ = false;

 public:
  static td::uint32 header_size() {
    return 4;
  }

  static td::uint32 max_data_size() {
    return (1u << 31) - 1;
  }

  static td::uint32 max_filename_size() {
    return (1u << 16) - 1;
  }

  static td::uint16 entry_header_magic() {
    return 0x1e8b;
  }

  static td::uint32 package_header_magic() {
    return 0xae8fdd01;
  }
};

}  // namespace tos
