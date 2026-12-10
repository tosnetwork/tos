#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>

#include "crypto/pq/consensus-pq-signer.h"
#include "crypto/pq/mldsa44.h"
#include "metrics/core-health.h"
int main() {
  auto key = tos::pq::ValidatorPQKeyStore::from_seed(std::string(32, '\x42'));
  assert(key.has_value());
  auto &stats44 = *tos::health::pq_stats(tos::pq::PQAlgorithmId::mldsa44, &tos::health::PqSuiteStats::sign);
  auto &stats87 = *tos::health::pq_stats(tos::pq::PQAlgorithmId::mldsa87, &tos::health::PqSuiteStats::sign);
  auto *stats65 = tos::health::pq_stats(tos::pq::PQAlgorithmId::mldsa65, &tos::health::PqSuiteStats::sign);
  assert(stats65 != nullptr);
  auto before = stats44.completed.load();
  tos::health::enabled.store(false);
  auto disabled = key->sign_consensus("health fixture disabled");
  assert(disabled.has_value());
  assert(stats44.completed.load() == before);
  tos::health::enabled.store(true);
  auto signature = key->sign_consensus("health fixture enabled");
  assert(signature.has_value());
  assert(stats44.completed.load() == before + 1);
  assert(stats44.failed.load() == 0);
  std::uint64_t count = 0;
  for (const auto &bucket : stats44.buckets[0]) {
    count += bucket.load();
  }
  assert(count == 1);
  assert(tos::pq::verify_mldsa44("health fixture enabled", tos::pq::simplex_sign_context, signature->signature,
                                 key->consensus_key().public_key) == tos::pq::VerifyResult::valid);
  auto invalid = key->sign_consensus(std::string(tos::pq::mldsa44_max_message_bytes + 1, 'x'));
  assert(!invalid.has_value());
  assert(stats44.completed.load() == before + 1);
  assert(stats44.failed.load() == 1);
  auto key87 = tos::pq::ValidatorPQKeyStore::from_seed(std::string(32, '\x43'), tos::pq::PQAlgorithmId::mldsa87);
  assert(key87.has_value());
  assert(key87->sign_consensus("health fixture suite 87").has_value());
  assert(stats87.completed.load() == 1);
  auto key65 = tos::pq::ValidatorPQKeyStore::from_seed(std::string(32, '\x65'), tos::pq::PQAlgorithmId::mldsa65);
  assert(key65.has_value());
  assert(key65->sign_consensus("health fixture suite 65").has_value());
  assert(!key65->sign_consensus(std::string(tos::pq::mldsa44_max_message_bytes + 1, 'x')));
  assert(stats65->completed.load() == 1);
  assert(stats65->failed.load() == 1);
  assert(stats87.completed.load() == 1);
  assert(stats87.failed.load() == 0);
  assert(stats44.completed.load() == before + 1);
}
