/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// The verdict of one timing run of the live probe, as a function of three counts only, so it
// can be checked without a server.
#pragma once

#include <cstddef>

namespace ro_timing {

enum class Verdict {
  // Every requested sample was answered.
  Passed,
  // At least one query failed, or the answers do not account for every requested sample.
  Failed,
  // No sample was requested. Nothing was measured, so the run is neither passed nor failed.
  Skipped,
};

inline const char* verdict_name(Verdict verdict) {
  switch (verdict) {
    case Verdict::Passed:
      return "PASSED";
    case Verdict::Failed:
      return "FAILED";
    case Verdict::Skipped:
      return "SKIPPED";
  }
  return "UNKNOWN";
}

// `requested` samples were asked for; `succeeded` were answered and `failed` were not.
// Timing figures describe the answered samples only, so a run with any failure is not a
// measurement of the requested load and fails as a whole.
inline Verdict verdict(std::size_t requested, std::size_t succeeded, std::size_t failed) {
  if (requested == 0) {
    // Counts without a request cannot come from a run that sent nothing.
    return succeeded == 0 && failed == 0 ? Verdict::Skipped : Verdict::Failed;
  }
  if (failed != 0) {
    return Verdict::Failed;
  }
  // With no failure left, every requested sample must have been answered exactly once.
  return succeeded == requested ? Verdict::Passed : Verdict::Failed;
}

}  // namespace ro_timing
