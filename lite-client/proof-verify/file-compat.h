/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// The few file operations of the verifier's command line that Windows names
// differently. Everywhere else these are the POSIX calls themselves.
#pragma once

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>

#include "td/utils/Status.h"

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <share.h>

#include "td/utils/port/config.h"
#include "td/utils/port/wstring_convert.h"
#else
#include <sys/file.h>
#include <unistd.h>
#endif

namespace tos::proofverify::files {

#ifdef _WIN32

// The calls below leave their reason in errno, which is no Windows error code.
inline td::Status failure(int code, td::Slice what) {
  char reason[128] = "";
  ::strerror_s(reason, sizeof(reason), code);
  return td::Status::Error(code, PSLICE() << what << ": " << reason);
}

// A resolved Windows path, one that starts with \\?\, is taken as it stands: '/'
// separates nothing in it.
inline std::string entry(const std::string& directory, const std::string& name) {
  return directory + "\\" + name;
}

// Paths are UTF-8 here, as the Rust side passes them; the narrow Windows calls
// would read them in the code page of the machine.
inline bool wide(const std::string& path, std::wstring& out) {
  auto converted = td::to_wstring(path);
  if (converted.is_error()) {
    errno = EINVAL;
    return false;
  }
  out = converted.move_as_ok();
  return true;
}

inline int open_wide(const std::string& path, int flags, int share, int mode) {
  std::wstring name;
  int fd = -1;
  if (!wide(path, name)) {
    return -1;
  }
  // Binary, always: a proof is not text, and no newline may be translated.
  return _wsopen_s(&fd, name.c_str(), flags | _O_BINARY | _O_NOINHERIT, share, mode) == 0 ? fd : -1;
}

inline int open_read(const std::string& path) {
  return open_wide(path, _O_RDONLY, _SH_DENYWR, 0);
}
inline int create_new(const std::string& path) {
  return open_wide(path, _O_WRONLY | _O_CREAT | _O_EXCL, _SH_DENYRW, _S_IREAD | _S_IWRITE);
}
// The file is opened for this process alone, and that is the lock: a second
// verifier cannot open it until this one closes it or ends.
inline int open_lock(const std::string& path) {
  return open_wide(path, _O_RDWR | _O_CREAT, _SH_DENYRW, _S_IREAD | _S_IWRITE);
}
inline bool lock(int) {
  return true;
}
inline bool regular_size(int fd, unsigned long long& size) {
  struct _stat64 info {};
  if (::_fstat64(fd, &info) != 0 || (info.st_mode & _S_IFMT) != _S_IFREG || info.st_size < 0) {
    return false;
  }
  size = static_cast<unsigned long long>(info.st_size);
  return true;
}
inline long long read(int fd, char* data, std::size_t size) {
  constexpr std::size_t kMost = 1u << 30;
  return ::_read(fd, data, static_cast<unsigned>(size < kMost ? size : kMost));
}
inline long long write(int fd, const char* data, std::size_t size) {
  constexpr std::size_t kMost = 1u << 30;
  return ::_write(fd, data, static_cast<unsigned>(size < kMost ? size : kMost));
}
inline bool sync(int fd) {
  return ::_commit(fd) == 0;
}
inline bool close(int fd) {
  return ::_close(fd) == 0;
}
inline bool exists(const std::string& path) {
  std::wstring name;
  return wide(path, name) && ::_waccess(name.c_str(), 0) == 0;
}
inline void remove(const std::string& path) {
  std::wstring name;
  if (wide(path, name)) {
    ::_wunlink(name.c_str());
  }
}
inline bool make_private_directory(const std::string& path) {
  std::wstring name;
  return wide(path, name) && ::_wmkdir(name.c_str()) == 0;
}
// Write-through: the call returns once the replacement itself is on the disk,
// so there is no directory left to flush.
inline bool replace(const std::string& from, const std::string& to) {
  std::wstring source;
  std::wstring target;
  if (!wide(from, source) || !wide(to, target)) {
    return false;
  }
  if (!::MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    const auto code = ::GetLastError();
    errno = code == ERROR_DISK_FULL || code == ERROR_HANDLE_DISK_FULL             ? ENOSPC
            : code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND ? ENOENT
                                                                           : EACCES;
    return false;
  }
  return true;
}

#else

inline td::Status failure(int code, td::Slice what) {
  return td::Status::PosixError(code, what);
}
inline std::string entry(const std::string& directory, const std::string& name) {
  return directory + "/" + name;
}
inline int open_read(const std::string& path) {
  return ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
}
inline int create_new(const std::string& path) {
  return ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
}
inline int open_lock(const std::string& path) {
  return ::open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
}
inline bool lock(int fd) {
  return ::flock(fd, LOCK_EX | LOCK_NB) == 0;
}
inline bool regular_size(int fd, unsigned long long& size) {
  struct stat info{};
  if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
    return false;
  }
  size = static_cast<unsigned long long>(info.st_size);
  return true;
}
inline long long read(int fd, char* data, std::size_t size) {
  return ::read(fd, data, size);
}
inline long long write(int fd, const char* data, std::size_t size) {
  return ::write(fd, data, size);
}
inline bool sync(int fd) {
  return ::fsync(fd) == 0;
}
inline bool close(int fd) {
  return ::close(fd) == 0;
}
inline bool exists(const std::string& path) {
  return ::access(path.c_str(), F_OK) == 0;
}
inline void remove(const std::string& path) {
  ::unlink(path.c_str());
}
inline bool make_private_directory(const std::string& path) {
  return ::mkdir(path.c_str(), 0700) == 0;
}
inline bool replace(const std::string& from, const std::string& to) {
  return ::rename(from.c_str(), to.c_str()) == 0;
}

#endif

}  // namespace tos::proofverify::files
