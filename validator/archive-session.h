// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once

#include <string>
#include <string_view>

#if defined(__linux__)
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "td/utils/logging.h"

namespace tos::validator {

// One private workspace per database. The directory itself is the lock:
// never replace its inode or remove another live manager's downloads.
class ArchiveSession {
 public:
  ArchiveSession() = default;
  ArchiveSession(const ArchiveSession &) = delete;
  ArchiveSession &operator=(const ArchiveSession &) = delete;

  ~ArchiveSession() {
#if defined(__linux__)
    if (dir_) {
      sweep();
      closedir(dir_);
    }
#endif
  }

  // A restart with prefetch disabled still reclaims the previous session.
  bool start(const std::string &tmp, bool enabled) {
#if defined(__linux__)
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int parent = open(tmp.c_str(), flags);
    if (parent < 0) {
      return false;
    }
    constexpr auto name = "archive-download";
    if (enabled && mkdirat(parent, name, 0700) && errno != EEXIST) {
      close(parent);
      return false;
    }
    int fd = openat(parent, name, flags);
    int error = errno;
    close(parent);
    if (fd < 0) {
      return !enabled && error == ENOENT;
    }
    struct stat st{};
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0777) != 0700 ||
        faccessat(fd, ".", W_OK | X_OK, AT_EACCESS) || flock(fd, LOCK_EX | LOCK_NB)) {
      close(fd);
      return false;
    }
    dir_ = fdopendir(fd);
    if (!dir_) {
      close(fd);
      return false;
    }
    sweep();
    if (enabled) {
      path_ = tmp + "/" + name + "/";
    } else {
      closedir(dir_);
      dir_ = nullptr;
    }
#else
    // Keep the existing temporary location on non-validator platforms.
    if (enabled) {
      path_ = tmp + "/";
    }
#endif
    return true;
  }

  const std::string &path() const {
    return path_;
  }

 private:
  std::string path_;
#if defined(__linux__)
  DIR *dir_ = nullptr;
  void sweep() {
    rewinddir(dir_);
    int fd = dirfd(dir_);
    unsigned removed = 0, errors = 0;
    while (true) {
      errno = 0;
      auto *entry = readdir(dir_);
      if (!entry) {
        errors += errno != 0;
        break;
      }
      // td::mkstemp uses tmpXXXXXXXXXX with six randomized characters on Linux.
      std::string_view name(entry->d_name);
      if (name.size() != 13 || name.substr(0, 7) != "tmpXXXX" ||
          name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 7) != name.npos) {
        continue;
      }
      struct stat st{};
      if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
        errors += errno != ENOENT;
      } else if (S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1) {
        if (unlinkat(fd, entry->d_name, 0) == 0) {
          ++removed;
        } else {
          errors += errno != ENOENT;
        }
      }
    }
    LOG_IF(INFO, removed) << "Archive session reclaimed " << removed << " temporary files";
    LOG_IF(WARNING, errors) << "Archive session cleanup errors: " << errors;
  }
#endif
};
}  // namespace tos::validator
