/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// Reading a 32-byte post-quantum seed off the local disk, and the conditions under which
// this machine refuses to.
//
// Two different secrets are kept this way and must never be kept the same place: the hot
// consensus key a validator signs with, and the offline controller root that authorises
// the stake and replaces that key. What makes each of them safe on disk is the same list
// of local facts -- a regular file this process owns, no group or world bits, a directory
// nobody else can write, exactly 32 bytes, and a path that is read rather than followed.
//
// The list lives here once. Two copies would be two sets of rules, and the one that
// drifted would be the one nobody read until a key was readable by somebody else.

#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace tos::pq::detail {

// The whole content of a key file. A key is a seed, not a container: no header to get
// wrong, no version to disagree about.
inline constexpr std::size_t seed_file_bytes = 32;

// Closes on every path out, including the ones that throw nothing and return early.
class Descriptor {
 public:
  explicit Descriptor(int fd) noexcept : fd_(fd) {
  }
  ~Descriptor() {
    if (fd_ >= 0) {
      ::close(fd_);
    }
  }
  Descriptor(const Descriptor&) = delete;
  Descriptor& operator=(const Descriptor&) = delete;
  int get() const noexcept {
    return fd_;
  }
  bool valid() const noexcept {
    return fd_ >= 0;
  }

 private:
  int fd_;
};

// A buffer that is wiped when it goes out of scope, however it goes out of scope.
template <std::size_t Size>
class ProtectedBuffer {
 public:
  ~ProtectedBuffer() {
    OPENSSL_cleanse(bytes.data(), bytes.size());
  }
  std::array<unsigned char, Size> bytes{};
};

using SeedBuffer = ProtectedBuffer<seed_file_bytes>;

inline std::string parent_directory(std::string_view path) {
  const auto slash = path.find_last_of('/');
  if (slash == std::string_view::npos) {
    return ".";
  }
  if (slash == 0) {
    return "/";
  }
  return std::string(path.substr(0, slash));
}

// Anyone who can write the directory can replace the key in it, so the directory is part
// of what protects the key and is checked with it.
inline bool directory_is_private(std::string_view path) noexcept {
  struct stat st{};
  if (::stat(parent_directory(path).c_str(), &st) != 0) {
    return false;
  }
  return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

// Which protection a file failed. The caller maps these onto its own error type, so the
// words an operator reads stay with the key they are about.
enum class SeedFileRefusal {
  cannot_open,
  not_a_regular_file,
  wrong_owner,
  readable_by_others,
  directory_writable,
  wrong_size,
  read_failed,
};

// Opens `path` the way a seed is read: read-only, close-on-exec, not following a symlink,
// and without blocking, so a FIFO at the path is refused by the checks below rather than
// waited on until something writes to it. Returns -1 when it cannot be opened.
inline int open_seed_file(std::string_view path) noexcept {
  const std::string name(path);
  return ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
}

// Check the file open at `fd` (from open_seed_file) against every protection and read its
// seed through that same descriptor, or say which protection refused it. `path` is only
// where the file was opened from, for the directory check; the file judged and read is the
// one the descriptor refers to, whatever the path names by now.
inline std::optional<SeedFileRefusal> read_protected_seed_from(int fd, std::string_view path,
                                                               std::span<unsigned char> bytes) noexcept {
  struct stat st{};
  if (::fstat(fd, &st) != 0) {
    return SeedFileRefusal::cannot_open;
  }
  if (!S_ISREG(st.st_mode)) {
    return SeedFileRefusal::not_a_regular_file;
  }
  // Blocking is restored once the file is known to be regular, where it makes no
  // difference anyway.
  const int flags = ::fcntl(fd, F_GETFL);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
    return SeedFileRefusal::cannot_open;
  }
  if (st.st_uid != ::geteuid()) {
    return SeedFileRefusal::wrong_owner;
  }
  if ((st.st_mode & 077) != 0) {
    return SeedFileRefusal::readable_by_others;
  }
  if (!directory_is_private(path)) {
    return SeedFileRefusal::directory_writable;
  }
  if (st.st_size != static_cast<off_t>(bytes.size())) {
    return SeedFileRefusal::wrong_size;
  }

  // Positioned reads from the start, so the result does not depend on where the
  // descriptor's offset happens to be.
  std::size_t read_so_far = 0;
  while (read_so_far < bytes.size()) {
    const auto n = ::pread(fd, bytes.data() + read_so_far, bytes.size() - read_so_far, static_cast<off_t>(read_so_far));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return SeedFileRefusal::read_failed;
    }
    read_so_far += static_cast<std::size_t>(n);
  }
  return std::nullopt;
}

inline std::optional<SeedFileRefusal> read_protected_seed_from(int fd, std::string_view path,
                                                               SeedBuffer& seed) noexcept {
  return read_protected_seed_from(fd, path, seed.bytes);
}

// Read the seed at `path`, or say which protection refused it. A symlink is refused
// rather than followed: the path an operator configured is the file that is read.
inline std::optional<SeedFileRefusal> read_protected_seed(std::string_view path, SeedBuffer& seed) noexcept {
  Descriptor fd(open_seed_file(path));
  if (!fd.valid()) {
    return SeedFileRefusal::cannot_open;
  }
  return read_protected_seed_from(fd.get(), path, seed);
}

}  // namespace tos::pq::detail
