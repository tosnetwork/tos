/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>

#include "block/send-settlement.h"

using namespace block::settlement;

extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();
extern "C" std::uint64_t nondet_ulong();

static Amount arbitrary() {
  return Amount{nondet_ulong()} << 64 | nondet_ulong();
}

// The codec supplies independent success bits, a root size and a token.
// Keep both monetary fields observable on the input to the packer.
struct Codec {
  bool net, rest, value, fee, header, root, valid, generated;
  unsigned bits, token;
};

static Codec codec;
static unsigned imports, finalized;

namespace td {
struct RefInt256 {
  Amount value;
  bool present;
  bool is_null() const {
    return !present;
  }
  RefInt256& write() {
    return *this;
  }
  bool import_bytes(const unsigned char* bytes, unsigned len, bool sign) {
    if (sign || len != 16)
      return false;
    for (unsigned i = 0; i < len; ++i)
      value = (value << 8) | bytes[i];
    present = imports++ == 0 ? codec.net : codec.rest;
    return present;
  }
};

static RefInt256 zero_refint() {
  return {};
}
}  // namespace td

struct Coins {
  td::RefInt256 tomis;
  bool pack_to(Amount& dest) const {
    dest = tomis.value;
    return codec.value;
  }
};

struct Header {
  Amount value, fwd_fee;
  unsigned route;
};

struct Message {
  Header info;
  unsigned body;
};

template <typename T>
struct Ref {
  unsigned token;
};

namespace vm {
struct Cell {};
struct CellBuilder {
  unsigned size() const {
    return codec.bits;
  }
  Ref<Cell> finalize() const {
    ++finalized;
    return {codec.token};
  }
};
}  // namespace vm

namespace block::tlb {
struct Currency {
  bool pack_integer(Amount& out, const td::RefInt256& x) const {
    out = x.value;
    return codec.fee;
  }
};
static const Currency t_Tomis{};
struct Check {
  bool generated;
  bool validate_ref(Ref<vm::Cell> x) const {
    return x.token == codec.token && (generated ? codec.generated : codec.valid);
  }
};
static const Check t_Message{false};
}  // namespace block::tlb

namespace block::gen {
static const tlb::Check t_Message_Any{true};
static const unsigned t_MessageRelaxed_Any = 1;
}  // namespace block::gen

static Message encoded;
static bool attempted;

namespace tlb {
static bool csr_pack(Header& out, const Header& h) {
  out = h;
  return codec.header;
}
static bool type_pack(vm::CellBuilder&, unsigned tag, const Message& input) {
  attempted = true;
  encoded = input;
  return tag == block::gen::t_MessageRelaxed_Any && codec.root;
}
}  // namespace tlb

enum class Path { fallback, retry, publish };

struct Outcome {
  Path path;
  Ending state;
  unsigned token;
  Outcome() : path(Path::fallback), state{}, token(0) {
  }
  Outcome(int n) : path(n == -2 ? Path::retry : Path::fallback), state{}, token(0) {
    assert(n == -2);
  }
  Outcome(Ending e, unsigned t) : path(Path::publish), state(e), token(t) {
  }
};

struct Choice {
  Limits limits;
};

static Outcome pack(Ending end, const Choice& d, int redoing, const Message& msg, const Header& info) {
  Coins coins{};
  Book before{};
#include <trial.inc>
  return {end, end.packed ? packed.token : 0};
}

extern "C" void trial() {
  codec = {nondet_bool(), nondet_bool(), nondet_bool(), nondet_bool(), nondet_bool(),
           nondet_bool(), nondet_bool(), nondet_bool(), nondet_uint(), nondet_uint()};
  if (codec.bits > 1023)
    return;
  const int layout = static_cast<int>(nondet_uint() % 3);
  const Choice d{{0, 0, nondet_ulong(), nondet_ulong()}};
  const Code code = nondet_bool() ? Code::sent : nondet_bool() ? Code::too_big : Code::unpaid;
  const Ending input{true,        false,       code,        arbitrary(),    arbitrary(),
                     arbitrary(), arbitrary(), arbitrary(), nondet_ulong(), nondet_ulong()};
  const Message msg{{arbitrary(), arbitrary(), nondet_uint()}, nondet_uint()};
  const Header info{arbitrary(), arbitrary(), nondet_uint()};
  const Outcome result = pack(input, d, layout, msg, info);
  const bool send = code == Code::sent;
  const bool ready = send && codec.net && codec.rest && codec.value && codec.fee && codec.header;
  const bool large = input.cells + 1 > d.limits.all_cells || input.bits + codec.bits > d.limits.all_bits;
  const bool complete = ready && codec.root && (large || (codec.valid && codec.generated));
  assert(imports == (send ? 2 : 0));
  assert(attempted == ready);
  assert(finalized == (ready && codec.root && !large));
  if (ready) {
    assert(encoded.info.value == input.net);
    assert(encoded.info.fwd_fee == input.rest);
    assert(encoded.info.route == info.route);
    assert(encoded.body == msg.body);
  }
  assert(result.path == (!send || complete                     ? Path::publish
                         : ready && !codec.root && layout != 2 ? Path::retry
                                                               : Path::fallback));
  if (result.path != Path::publish)
    return;
  const bool refused = send && large;
  assert(result.state.fits && result.state.packed == (send && !large));
  assert(result.state.code == (refused ? Code::too_much : code));
  assert(result.state.fine == input.fine);
  assert(result.state.debit == (refused ? 0 : input.debit));
  assert(result.state.net == (refused ? 0 : input.net));
  assert(result.state.mine == (refused ? 0 : input.mine));
  assert(result.state.rest == (refused ? 0 : input.rest));
  assert(result.state.cells == (refused ? 0 : input.cells + static_cast<unsigned>(send)));
  assert(result.state.bits == (refused ? 0 : input.bits + (send ? codec.bits : 0)));
  assert(result.token == (send && !large ? codec.token : 0));
}
