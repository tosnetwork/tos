/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */

// Provisioning for the post-quantum consensus keys a validator host holds.
//
// The node reads its consensus key from a file it does not create. This puts one there,
// puts a saved one back, or says which key a file already holds -- under exactly the
// rules the node loads it by, so a key this reports as written is one the node will
// accept, and a key it refuses is one the node would have refused at startup.
//
// Nothing prints the expanded secret, and only one command prints the seed: `export`,
// which exists to move a key generated offline onto the validator host. It writes to a
// pipe and nowhere else, so the seed goes into `import` on the other side, or into an
// encryption program, and never onto a screen or into a file left behind by a redirect.
//
// It also points a stopped node at its key: `bind-node` writes the validator id and the
// key file into the node's configuration, after checking the key the way the node will;
// and, for a rotation without downtime, adds, removes and lists the further keys a node
// holds alongside it (`add-node-key`, `remove-node-key`, `list-node-keys`).

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <openssl/crypto.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <variant>

#include "consensus-key-file.h"
#include "consensus-node-config.h"
#include "seed-file.h"
#include "signing-ledger.h"

namespace {

// Through the same formatter the node logs identities with, so the two read alike.
void print_hex(std::string_view bytes) {
  std::fputs(tos::pq::identity_hex(bytes).c_str(), stdout);
}

constexpr std::pair<std::string_view, tos::pq::PQAlgorithmId> algorithms[] = {
    {"mldsa44", tos::pq::PQAlgorithmId::mldsa44},
    {"mldsa65", tos::pq::PQAlgorithmId::mldsa65},
    {"mldsa87", tos::pq::PQAlgorithmId::mldsa87},
};

std::string_view algorithm_name(tos::pq::PQAlgorithmId algorithm) {
  for (const auto& [name, id] : algorithms) {
    if (id == algorithm) {
      return name;
    }
  }
  return "unknown";
}

tos::pq::PQAlgorithmId algorithm_id(std::string_view name) {
  for (const auto& [label, id] : algorithms) {
    if (label == name) {
      return id;
    }
  }
  return tos::pq::PQAlgorithmId::unknown;
}

// What a validator set records for this key, and nothing else. The identity is derived
// from the file every time rather than remembered, because the point of printing it is
// to compare it against what the chain says.
void report(const tos::pq::ConsensusPQKey& key) {
  const auto name = algorithm_name(key.algorithm_id);
  std::printf("algorithm %.*s\nkey_id    ", static_cast<int>(name.size()), name.data());
  print_hex(std::string_view(reinterpret_cast<const char*>(key.key_id.data()), key.key_id.size()));
  std::fputs("\npublic    ", stdout);
  print_hex(key.public_key);
  std::fputc('\n', stdout);
}

int refuse(tos::pq::ConsensusKeyFileError error, std::string_view path) {
  std::fprintf(stderr, "%.*s: %s\n", static_cast<int>(path.size()), path.data(), tos::pq::describe(error));
  return 1;
}

// A seed arrives as hexadecimal on standard input, never as an argument: an argument is
// visible to every process on the host for as long as this one runs.
//
// Whitespace is allowed around the digits and nowhere else. Allowing it between them
// would mean a seed could be written in more than one way, and two operators comparing
// what they typed against what a key derives would have no reason to expect the same
// answer.
bool read_seed_hex(std::string& seed) {
  constexpr std::size_t legacy_digits = 2 * tos::pq::consensus_seed_bytes;
  constexpr std::size_t tagged_digits = 2 * tos::pq::tagged_consensus_key_bytes;
  // Every ASCII space, not a chosen few: a seed pasted from a file that ends in a form
  // feed is the same seed, and refusing it would be a rule about the operator's editor.
  auto is_space = [](int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'; };

  std::string text;
  text.reserve(tagged_digits);
  bool ended = false;  // whitespace after the digits: nothing may follow it
  int c;
  while ((c = std::fgetc(stdin)) != EOF) {
    if (is_space(c)) {
      ended = !text.empty();
      continue;
    }
    if (ended || text.size() >= tagged_digits) {
      OPENSSL_cleanse(text.data(), text.size());
      return false;
    }
    text.push_back(static_cast<char>(c));
  }
  if (std::ferror(stdin) || (text.size() != legacy_digits && text.size() != tagged_digits)) {
    OPENSSL_cleanse(text.data(), text.size());
    return false;
  }
  auto nibble = [](char h) -> int {
    if (h >= '0' && h <= '9') {
      return h - '0';
    }
    if (h >= 'a' && h <= 'f') {
      return h - 'a' + 10;
    }
    if (h >= 'A' && h <= 'F') {
      return h - 'A' + 10;
    }
    return -1;
  };
  seed.assign(text.size() / 2, '\0');
  for (std::size_t i = 0; i < seed.size(); i++) {
    const int hi = nibble(text[2 * i]);
    const int lo = nibble(text[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      OPENSSL_cleanse(text.data(), text.size());
      OPENSSL_cleanse(seed.data(), seed.size());
      return false;
    }
    seed[i] = static_cast<char>(hi * 16 + lo);
  }
  OPENSSL_cleanse(text.data(), text.size());
  return true;
}

int usage() {
  std::fputs(
      "usage: tos-pq-consensus-key generate KEYFILE [--algorithm mldsa44|mldsa65|mldsa87]\n"
      "       tos-pq-consensus-key import KEYFILE   (64 legacy or 80 tagged hex characters on stdin)\n"
      "       tos-pq-consensus-key show KEYFILE [--algorithm mldsa44|mldsa65|mldsa87]\n"
      "       tos-pq-consensus-key export KEYFILE   (the seed to a pipe, never a terminal or file)\n"
      "       tos-pq-consensus-key bind-node [--replace] DB_ROOT KEYFILE VALIDATOR_ID\n"
      "       tos-pq-consensus-key add-node-key DB_ROOT KEYFILE VALID_FROM [EXPIRE_AT]\n"
      "       tos-pq-consensus-key remove-node-key DB_ROOT KEYFILE|KEY_ID\n"
      "       tos-pq-consensus-key list-node-keys DB_ROOT\n"
      "       tos-pq-consensus-key init-signing-ledger --genesis-ceremony DB_ROOT VALIDATOR_ID\n"
      "                                            ZEROSTATE_ROOT_HASH ZEROSTATE_FILE_HASH\n"
      "\n"
      "generate, import and show print the identity the validator set records for the\n"
      "key. Only export prints the key itself.\n"
      "\n"
      "bind-node sets extraconfig.pq_consensus in DB_ROOT/config.json, where DB_ROOT is\n"
      "the node's -D directory. Run it as the node's service account: it checks KEYFILE\n"
      "(an absolute path) under the rules the node loads it by. VALIDATOR_ID is the\n"
      "staking account's id (the wallet or pool that sends the stake), as 64 hex digits\n"
      "or -1:<64 hex digits>. A different\n"
      "binding already there is replaced only with --replace. It holds\n"
      "DB_ROOT/config.json.lock for the whole edit; a running node holds the same lock,\n"
      "so bind-node refuses while the node runs and the node refuses to start meanwhile.\n"
      "It refuses a configuration with content the engine's schema would drop. Exit\n"
      "status: 0 bound (or already bound), 1 refused, nothing written, 3 written but\n"
      "the directory flush failed, so durability is unconfirmed.\n"
      "\n"
      "add-node-key, remove-node-key and list-node-keys manage the several keys a bound\n"
      "node holds during a consensus key rotation. add-node-key and remove-node-key edit\n"
      "a stopped node's configuration exactly as bind-node does, with the same lock and\n"
      "exit statuses; a running node is changed with the console instead\n"
      "(add-pq-consensus-key, del-pq-consensus-key, get-pq-consensus-keys), which takes\n"
      "effect without a restart. VALID_FROM is the first election date (unix time) the\n"
      "key signs stakes for: a stake for an election is signed with the held key whose\n"
      "VALID_FROM is the greatest not after the election date, so two keys may not share\n"
      "one. EXPIRE_AT (unix time, default 0: never) is a hard deadline: from then on the\n"
      "key signs nothing, even in a validator group already running with it. Both are at\n"
      "most 2147483647. A key signs for a validator group only when that group's\n"
      "validator set lists it. remove-node-key cannot see validator sets: it refuses only\n"
      "the last key and a removal that would leave only expired keys.\n"
      "list-node-keys reads without the lock and works beside a running node.\n"
      "\n"
      "init-signing-ledger --genesis-ceremony creates the node's signing ledger as one\n"
      "that asserts the identity has never signed, starting at the zerostate whose root\n"
      "and file hashes are given (the global config's validator.zero_state). It is safe\n"
      "only for a fresh identity created for this zerostate: never run it for a key that\n"
      "has signed anything. It takes the configuration lock of a stopped node, and\n"
      "refuses when a signing ledger or any consensus session directory is already there.\n"
      "\n"
      "Rotating the consensus key from A to B without downtime. The node\n"
      "holds A and B together: A keeps signing for every validator set that lists A,\n"
      "and B signs every stake from the next election on.\n"
      "  1. offline:   tos-pq-consensus-key generate NEXT.seed   (note its key_id, B)\n"
      "  2. offline:   tos-pq-consensus-key export NEXT.seed | ENCRYPT > MEDIUM\n"
      "     host:      DECRYPT < MEDIUM | tos-pq-consensus-key import KEYDIR/pq-consensus-next.seed\n"
      "     (or, with a direct link, export | ssh HOST tos-pq-consensus-key import ...)\n"
      "  3. host:      add B alongside A, valid from the next election's date E (or any\n"
      "     time after the current election's date):\n"
      "       running node:  validator-engine-console: add-pq-consensus-key\n"
      "                        KEYDIR/pq-consensus-next.seed E 0\n"
      "       stopped node:  tos-pq-consensus-key add-node-key DB_ROOT\n"
      "                        KEYDIR/pq-consensus-next.seed E\n"
      "     and confirm with get-pq-consensus-keys (or list-node-keys) that both are held.\n"
      "  4. the stake for election E is signed with B and carries B: the schedule assigns\n"
      "     it by its window, with no override (create-stake-authorization-with-key E ...\n"
      "     B only asserts it, and is refused if the schedule names another key).\n"
      "     Confirm the elector accepted it under the same staking account.\n"
      "  5. keep A until no validator set lists it any more: the set that lists A has\n"
      "     ended (its utime_until has passed and Config34, and Config36 while a next set\n"
      "     is pending, list this validator with B) and no stake is still held under A.\n"
      "  6. remove A: del-pq-consensus-key A on the running node (it refuses while a\n"
      "     current, previous or next set lists A), or remove-node-key on a stopped one.\n"
      "  7. destroy every other copy of A's seed and of B's seed except the encrypted\n"
      "     offline backup of B.\n",
      stderr);
  return 2;
}

// The encoded seed, as the hexadecimal digits `import` reads, to standard output -- but only when standard
// output is a pipe or a socket. A terminal would put the seed on a screen and in its
// scrollback; a regular file would leave it on a disk, readable under whatever umask the
// shell had. Both are refused before the key is read.
int export_seed(std::string_view path) {
  struct stat out{};
  if (::fstat(STDOUT_FILENO, &out) != 0 || ::isatty(STDOUT_FILENO) ||
      !(S_ISFIFO(out.st_mode) || S_ISSOCK(out.st_mode))) {
    std::fputs(
        "refusing to export: standard output is not a pipe. Pipe the seed into\n"
        "`tos-pq-consensus-key import` or an encryption program; it is never written to a\n"
        "terminal or a file.\n",
        stderr);
    return 1;
  }

  tos::pq::ConsensusKeyMaterial key;
  if (auto refused = tos::pq::read_consensus_key_material(path, key)) {
    return refuse(*refused, path);
  }
  // Derive the identity from the same bytes that will be exported.
  auto store = tos::pq::ValidatorPQKeyStore::from_seed(key.seed(), key.algorithm);
  if (!store) {
    return refuse(tos::pq::ConsensusKeyFileError::derivation_failed, path);
  }

  std::array<char, 2 * tos::pq::tagged_consensus_key_bytes + 1> text{};
  static const char digits[] = "0123456789abcdef";
  const auto encoded = key.encoded();
  const std::size_t size = 2 * encoded.size() + 1;
  for (std::size_t i = 0; i < encoded.size(); ++i) {
    const auto byte = static_cast<unsigned char>(encoded[i]);
    text[2 * i] = digits[byte >> 4];
    text[2 * i + 1] = digits[byte & 15];
  }
  text[size - 1] = '\n';

  // A reader that goes away must be an error this reports, not a signal that ends the
  // process before it can say the seed did not arrive.
  std::signal(SIGPIPE, SIG_IGN);
  std::size_t written = 0;
  bool complete = true;
  while (written < size) {
    const auto n = ::write(STDOUT_FILENO, text.data() + written, size - written);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      complete = false;
      break;
    }
    written += static_cast<std::size_t>(n);
  }
  OPENSSL_cleanse(text.data(), text.size());
  if (!complete) {
    std::fputs("the seed could not be written in full to standard output\n", stderr);
    return 1;
  }

  const auto& key_id = store->consensus_key().key_id;
  std::fputs(
      "WARNING: the consensus seed for this key was written to standard output.\n"
      "WARNING: whoever holds it can sign as this validator. Import it, or encrypt it,\n"
      "WARNING: and leave no other copy.\n"
      "key_id    ",
      stderr);
  for (unsigned char c : key_id) {
    std::fputc(digits[c >> 4], stderr);
    std::fputc(digits[c & 15], stderr);
  }
  std::fputc('\n', stderr);
  return 0;
}

int bind_node(int argc, char** argv) {
  tos::pq::NodeConsensusBinding binding;
  int next = 2;
  if (argc == 6 && std::string_view(argv[2]) == "--replace") {
    binding.replace = true;
    next = 3;
  } else if (argc != 5) {
    return usage();
  }
  binding.db_root = argv[next];
  binding.key_file = argv[next + 1];
  std::string why;
  if (!tos::pq::parse_validator_id(argv[next + 2], binding.validator_id, why)) {
    std::fprintf(stderr, "%s\n", why.c_str());
    return 1;
  }
  tos::pq::NodeConsensusBindingResult result;
  const auto outcome = tos::pq::bind_node_consensus_key(binding, result, why);
  const char* state = nullptr;
  switch (outcome) {
    case tos::pq::NodeBindingOutcome::refused:
      std::fprintf(stderr, "%s\n", why.c_str());
      return 1;
    case tos::pq::NodeBindingOutcome::unchanged:
      state = "unchanged";
      break;
    case tos::pq::NodeBindingOutcome::applied:
    case tos::pq::NodeBindingOutcome::applied_not_durable:
      state = "updated";
      break;
  }
  std::fputs("validator_id ", stdout);
  print_hex(std::string_view(reinterpret_cast<const char*>(binding.validator_id.data()), binding.validator_id.size()));
  std::fputs("\nkey_id       ", stdout);
  print_hex(std::string_view(reinterpret_cast<const char*>(result.key_id.data()), result.key_id.size()));
  std::fprintf(stdout, "\nkey_file     %s\nconfig       %s %s\n", binding.key_file.c_str(), result.config_path.c_str(),
               state);
  if (outcome == tos::pq::NodeBindingOutcome::applied_not_durable) {
    // The binding is in place and the node will read it; only its survival of a crash is
    // unconfirmed. A distinct status lets a script tell this from both success and refusal.
    std::fprintf(stderr,
                 "%s\nthe new configuration is in place, but not confirmed durable: run `sync` before relying "
                 "on it\n",
                 why.c_str());
    return 3;
  }
  return 0;
}

// A unix time as an operator types it: decimal digits, nothing else, at most 2^31 - 1
// (what a configuration can state; see consensus-config-json.h).
bool parse_unix_time(std::string_view text, std::uint32_t& out) {
  if (text.empty() || text.size() > 10) {
    return false;
  }
  std::uint64_t value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + static_cast<std::uint64_t>(c - '0');
  }
  if (value > 0x7fffffffULL) {
    return false;
  }
  out = static_cast<std::uint32_t>(value);
  return true;
}

std::uint32_t unix_now() {
  const auto now = std::time(nullptr);
  if (now <= 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(now) > 0xffffffffULL ? 0xffffffffU : static_cast<std::uint32_t>(now);
}

// What every configuration edit reports: the key, the file, and whether anything changed.
int report_edit(tos::pq::NodeBindingOutcome outcome, const tos::pq::NodeConsensusBindingResult& result,
                std::string_view key_file, const std::string& why) {
  const char* state = nullptr;
  switch (outcome) {
    case tos::pq::NodeBindingOutcome::refused:
      std::fprintf(stderr, "%s\n", why.c_str());
      return 1;
    case tos::pq::NodeBindingOutcome::unchanged:
      state = "unchanged";
      break;
    case tos::pq::NodeBindingOutcome::applied:
    case tos::pq::NodeBindingOutcome::applied_not_durable:
      state = "updated";
      break;
  }
  std::fputs("key_id       ", stdout);
  print_hex(std::string_view(reinterpret_cast<const char*>(result.key_id.data()), result.key_id.size()));
  std::fprintf(stdout, "\nkey_file     %.*s\nconfig       %s %s\n", static_cast<int>(key_file.size()), key_file.data(),
               result.config_path.c_str(), state);
  if (outcome == tos::pq::NodeBindingOutcome::applied_not_durable) {
    std::fprintf(stderr,
                 "%s\nthe new configuration is in place, but not confirmed durable: run `sync` before relying "
                 "on it\n",
                 why.c_str());
    return 3;
  }
  return 0;
}

int add_node_key(int argc, char** argv) {
  if (argc != 5 && argc != 6) {
    return usage();
  }
  tos::pq::NodeConsensusKeyAddition addition;
  addition.db_root = argv[2];
  addition.key_file = argv[3];
  if (!parse_unix_time(argv[4], addition.valid_from)) {
    std::fputs("VALID_FROM is a unix time: decimal digits, at most 2147483647\n", stderr);
    return 1;
  }
  if (argc == 6 && !parse_unix_time(argv[5], addition.expire_at)) {
    std::fputs("EXPIRE_AT is a unix time: decimal digits, at most 2147483647 (0: never)\n", stderr);
    return 1;
  }
  addition.now = unix_now();
  tos::pq::NodeConsensusBindingResult result;
  std::string why;
  const auto outcome = tos::pq::add_node_consensus_key(addition, result, why);
  return report_edit(outcome, result, addition.key_file, why);
}

int remove_node_key(int argc, char** argv) {
  if (argc != 4) {
    return usage();
  }
  tos::pq::NodeConsensusKeyRemoval removal;
  removal.db_root = argv[2];
  removal.key = argv[3];
  removal.now = unix_now();
  tos::pq::NodeConsensusBindingResult result;
  std::string why;
  const auto outcome = tos::pq::remove_node_consensus_key(removal, result, why);
  return report_edit(outcome, result, removal.key, why);
}

int list_node_keys(int argc, char** argv) {
  if (argc != 3) {
    return usage();
  }
  tos::pq::NodeConsensusKeyListing listing;
  std::string why;
  if (!tos::pq::list_node_consensus_keys(argv[2], unix_now(), listing, why)) {
    std::fprintf(stderr, "%s\n", why.c_str());
    return 1;
  }
  std::fputs("validator_id ", stdout);
  print_hex(std::string_view(reinterpret_cast<const char*>(listing.validator_id.data()), listing.validator_id.size()));
  std::fputc('\n', stdout);
  for (const auto& key : listing.keys) {
    std::fputs("key ", stdout);
    if (key.loaded) {
      print_hex(std::string_view(reinterpret_cast<const char*>(key.key_id.data()), key.key_id.size()));
    } else {
      std::fputs("unreadable", stdout);
    }
    std::fprintf(stdout, " valid_from %u expire_at %u%s%s file %s\n", key.entry.valid_from, key.entry.expire_at,
                 key.expired ? " expired" : "", key.entry.primary ? " primary" : "", key.entry.key_file.c_str());
    if (!key.loaded) {
      std::fprintf(stdout, "  (%s)\n", key.refusal.c_str());
    }
  }
  return 0;
}

}  // namespace

namespace {

bool parse_hash(std::string_view text, td::Bits256& out) {
  if (text.size() != 64) {
    return false;
  }
  for (std::size_t i = 0; i < 32; ++i) {
    int value = 0;
    for (std::size_t j = 0; j < 2; ++j) {
      const char c = text[2 * i + j];
      int digit = -1;
      if (c >= '0' && c <= '9') {
        digit = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        digit = c - 'a' + 10;
      } else if (c >= 'A' && c <= 'F') {
        digit = c - 'A' + 10;
      }
      if (digit < 0) {
        return false;
      }
      value = value * 16 + digit;
    }
    out.data()[i] = static_cast<unsigned char>(value);
  }
  return true;
}

// Empty when `consensus` provably holds no consensus session directory: it does not exist,
// or every entry of it was read and none is a session. Otherwise the reason to refuse. A
// directory that cannot be opened or read to its end is not proof of anything.
std::string refuse_unless_no_sessions(const std::string& consensus) {
  DIR* dir = ::opendir(consensus.c_str());
  if (dir == nullptr) {
    if (errno == ENOENT) {
      return {};
    }
    return consensus + ": cannot be inspected for consensus session directories (" + std::strerror(errno) +
           "); refusing, since this node may have run validator groups";
  }
  std::string refused;
  while (true) {
    errno = 0;
    const auto* entry = ::readdir(dir);
    if (entry == nullptr) {
      if (errno != 0) {
        refused = consensus + ": cannot be read to its end (" + std::strerror(errno) +
                  "); refusing, since this node may have run validator groups";
      }
      break;
    }
    if (std::strncmp(entry->d_name, "consensus.", 10) == 0) {
      refused = consensus +
                " holds consensus session directories: this node has run validator groups, so it is not a fresh "
                "identity at genesis";
      break;
    }
    if (std::strncmp(entry->d_name, "signing-ledger.", 15) == 0) {
      refused = consensus + " holds a retained identity signing ledger; this is not a fresh genesis identity";
      break;
    }
  }
  ::closedir(dir);
  return refused;
}

// The genesis ceremony: a complete signing ledger, asserting that this node has never
// signed, whose history starts at the zerostate. Safe only for a fresh identity created for
// this zerostate; see the genesis runbook. It refuses wherever the node may have signed:
// with a ledger already there, or any consensus session directory.
int init_signing_ledger(int argc, char** argv) {
  if (argc != 7 || std::string_view(argv[2]) != "--genesis-ceremony") {
    return usage();
  }
  const std::string db_root = argv[3];
  std::array<std::uint8_t, 32> validator_id{};
  std::string why;
  if (!tos::pq::parse_validator_id(argv[4], validator_id, why)) {
    std::fprintf(stderr, "%s\n", why.c_str());
    return 1;
  }
  td::Bits256 root_hash;
  td::Bits256 file_hash;
  if (!parse_hash(argv[5], root_hash) || !parse_hash(argv[6], file_hash)) {
    std::fprintf(stderr, "the zerostate root and file hashes are 64 hexadecimal digits each\n");
    return 1;
  }
  const int lock = tos::pq::lock_stopped_node(db_root, why);
  if (lock < 0) {
    std::fprintf(stderr, "%s\n", why.c_str());
    return 1;
  }
  const std::string consensus = db_root + "/consensus";
  if (auto refused = refuse_unless_no_sessions(consensus); !refused.empty()) {
    ::close(lock);
    std::fprintf(stderr, "%s\n", refused.c_str());
    return 1;
  }
  td::Bits256 validator;
  std::memcpy(validator.data(), validator_id.data(), 32);
  const tos::BlockIdExt zerostate{tos::masterchainId, tos::shardIdAll, 0, root_hash, file_hash};
  auto created = tos::validator::consensus::signing::create_ledger(
      tos::validator::consensus::signing::ledger_dir(db_root), validator,
      tos::validator::consensus::signing::default_file_ops(), zerostate);
  ::close(lock);
  if (created.is_error()) {
    std::fprintf(stderr, "%s\n", created.message().c_str());
    return 1;
  }
  std::fprintf(stdout, "signing ledger %s created complete at the zerostate %s\n",
               tos::validator::consensus::signing::ledger_dir(db_root).c_str(), zerostate.to_str().c_str());
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc >= 2 && std::string_view(argv[1]) == "init-signing-ledger") {
    return init_signing_ledger(argc, argv);
  }
  if (argc >= 2 && std::string_view(argv[1]) == "bind-node") {
    return bind_node(argc, argv);
  }
  if (argc >= 2 && std::string_view(argv[1]) == "add-node-key") {
    return add_node_key(argc, argv);
  }
  if (argc >= 2 && std::string_view(argv[1]) == "remove-node-key") {
    return remove_node_key(argc, argv);
  }
  if (argc >= 2 && std::string_view(argv[1]) == "list-node-keys") {
    return list_node_keys(argc, argv);
  }
  if (argc != 3 && argc != 5) {
    return usage();
  }
  const std::string_view command(argv[1]);
  const std::string_view path(argv[2]);
  auto algorithm = tos::pq::PQAlgorithmId::mldsa44;
  if (argc == 5) {
    if ((command != "generate" && command != "show") || std::string_view(argv[3]) != "--algorithm") {
      return usage();
    }
    algorithm = algorithm_id(argv[4]);
    if (algorithm == tos::pq::PQAlgorithmId::unknown) {
      std::fputs("unknown consensus algorithm; use mldsa44, mldsa65, or mldsa87\n", stderr);
      return 1;
    }
  }

  if (command == "export") {
    return export_seed(path);
  }

  if (command == "generate") {
    auto made = tos::pq::create_consensus_key(path, algorithm);
    if (std::holds_alternative<tos::pq::ConsensusKeyFileError>(made)) {
      return refuse(std::get<tos::pq::ConsensusKeyFileError>(made), path);
    }
    report(std::get<tos::pq::ConsensusPQKey>(made));
    return 0;
  }

  if (command == "import") {
    std::string seed;
    if (!read_seed_hex(seed)) {
      std::fputs(
          "a consensus key needs 64 legacy or 80 tagged hexadecimal characters, with optional surrounding whitespace\n",
          stderr);
      return 1;
    }
    auto placed = tos::pq::import_consensus_key(path, seed);
    OPENSSL_cleanse(seed.data(), seed.size());
    if (std::holds_alternative<tos::pq::ConsensusKeyFileError>(placed)) {
      return refuse(std::get<tos::pq::ConsensusKeyFileError>(placed), path);
    }
    report(std::get<tos::pq::ConsensusPQKey>(placed));
    return 0;
  }

  if (command == "show") {
    auto loaded = tos::pq::load_consensus_key(path);
    if (std::holds_alternative<tos::pq::ConsensusKeyFileError>(loaded)) {
      return refuse(std::get<tos::pq::ConsensusKeyFileError>(loaded), path);
    }
    const auto& key = std::get<tos::pq::ValidatorPQKeyStore>(loaded).consensus_key();
    if (key.algorithm_id != algorithm) {
      std::fputs("key algorithm does not match --algorithm (default: mldsa44)\n", stderr);
      return 1;
    }
    report(key);
    return 0;
  }

  return usage();
}
