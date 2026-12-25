/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What the shielded pool owes, holds, writes and sends. The handlers, the reading and writing
// of the state, the reading of an order, the message of a payment and all checks of money are the text of
// the contract. Its trees, hashes, signatures and proofs are models: any of them can refuse, and what
// they are asked about is held to what arrived.
#include <cassert>

using u128 = unsigned __int128;
using num = __int128;
#include <rules/pool.h>

extern "C" __int128 nondet_int128();
extern "C" bool nondet_bool();
extern "C" void __ESBMC_assume(bool);

const num kAmount = static_cast<num>(1) << 120;
const num kLeaves = static_cast<num>(1) << 32;
const num kWord = static_cast<num>(1) << 64;

num below(num bound) {
  num n = nondet_int128();
  __ESBMC_assume(n >= 0 && n < bound);
  return n;
}
bool rule(u128 answer) {
  return answer == 1;
}

// What arrives.
enum Order { kDeposit, kTransfer, kPayment, kTopUp, kBack, kStray, kPlain, kUnknown };
struct Input {
  Order order;
  num value, balance, most, forward, agreed, now, op;
  bool knows_amount;
} in;
// What became of it.
struct Outcome {
  bool accepted, written, authentic, anchored, authorized, proved, preserved, spends, reserved, sent;
  num limit, asked, coins[2], read, amount, fee, note, leaf, leaf_at, appended, digest, nullifier[2], inserted;
  num reserve, mode, out, preserved_root, preserved_epoch, owner;
  int frontier, anchors, outgoing, recipient, body, recovery_data;
  // What arrived, by its place, and what the bundles held.
  num word[8], anchor_root, bodies[3], returned[4];
  int data[4], keys[4];
  num root, null_root, null_next, epoch;
} out;

/// Cells, as what was written into them in order. ///
enum { kBody = -2, kHeader, kNone, kState, kMessage, kFull = 99, kOther };
const int kPieces = 12;
const int kCoins = -1, kAddress = -2;
struct Piece {
  num n;
  int width;
};
struct Content {
  Piece piece[kPieces];
  int ref[4];
  int pieces, refs;
};
Content cells[4];
int next_cell = 2;
int next_other = kOther;

struct slice;
struct cell {
  int id = kNone;
  slice begin_parse() const;
};
cell other() {
  return {++next_other};
}
struct slice {
  // A cell above, or a part of what arrived, which holds anything.
  int from = kNone;
  int at = 0;
  int ref = 0;
  num load_uint(int width) {
    if (from > kNone) {
      assert(at < cells[from].pieces && cells[from].piece[at].width == width);
      return cells[from].piece[at++].n;
    }
    if (at++ == 0 && from != kNone) {
      assert(width == (from == kHeader ? 4 : 32));
      // The last of the four bits says that the message came back.
      return from == kHeader ? 2 * below(4) + (in.order == kBack || in.order == kStray) : in.op;
    }
    num n = width == 256 ? below(static_cast<num>(1) << 126) : below(static_cast<num>(1) << width);
    if (from == kBody) {
      assert(at < 8);
      out.word[at] = n;
      if (in.order == kDeposit && width == 256) {
        out.owner = n;
      }
    }
    return n;
  }
  num load_coins() {
    if (from > kNone) {
      assert(at < cells[from].pieces && cells[from].piece[at].width == kCoins);
      return cells[from].piece[at++].n;
    }
    num n = below(kAmount);
    assert(out.read < 2);
    if (in.order == kTransfer && out.read == 0) {
      __ESBMC_assume(n == 0);
    }
    if (in.order == kPayment && out.read == 0) {
      __ESBMC_assume(n > 0);
    }
    out.coins[static_cast<int>(out.read++)] = n;
    return n;
  }
  num preload_uint(int width) const {
    assert(from <= kNone);
    if (width == 32) {
      // The mark of a payment that came back.
      return in.order == kBack ? static_cast<num>(0xfffffffe) : below(static_cast<num>(0xfffffffe));
    }
    return below(static_cast<num>(1) << width);
  }
  cell load_ref() {
    if (from > kNone) {
      assert(ref < cells[from].refs);
      return {cells[from].ref[ref++]};
    }
    cell c = other();
    if (in.order == kDeposit) {
      out.data[0] = c.id;
    }
    return c;
  }
  slice load_msg_addr() {
    // Of the header, it is who sent the message.
    assert(from != kHeader || at == 1);
    out.recipient = ++next_other;
    return {kNone, out.recipient, 0};
  }
  slice load_bits(int) {
    return {};
  }
  num slice_refs() const {
    return from > kNone ? cells[from].refs - ref : below(5);
  }
  num slice_bits() const {
    assert(from <= kNone);
    num n = below(1024);
    // What is not of the pool may be short too.
    __ESBMC_assume(in.order != kPlain || n < 32);
    __ESBMC_assume(in.order == kPlain || in.order == kStray || n >= 32);
    return n;
  }
  num slice_empty_q() const {
    return from > kNone ? (at == cells[from].pieces && ref == cells[from].refs ? -1 : 0) : (nondet_bool() ? -1 : 0);
  }
};
slice cell::begin_parse() const {
  assert(id == kState || id == kFull);
  return {id == kFull ? static_cast<int>(kHeader) : id, 0, 0};
}
struct builder {
  Content c = {};
  builder put(num n, int width) const {
    builder b = *this;
    assert(b.c.pieces < kPieces);
    // The node refuses to write what does not fit.
    assert(n >= 0 &&
           (width == kCoins ? n < kAmount : width == kAddress || width >= 126 || n < (static_cast<num>(1) << width)));
    b.c.piece[b.c.pieces++] = {n, width};
    return b;
  }
  builder store_uint(num n, int width) const {
    return put(n, width);
  }
  builder store_coins(num n) const {
    return put(n, kCoins);
  }
  builder store_tomis(num n) const {
    return put(n, kCoins);
  }
  builder store_slice(slice s) const {
    return put(s.at, kAddress);
  }
  builder store_ref(cell x) const {
    builder b = *this;
    assert(b.c.refs < 4);
    b.c.ref[b.c.refs++] = x.id;
    return b;
  }
  void write(Content& to) const {
    for (int i = 0; i < kPieces; i++) {
      to.piece[i].n = c.piece[i].n;
      to.piece[i].width = c.piece[i].width;
    }
    for (int i = 0; i < 4; i++) {
      to.ref[i] = c.ref[i];
    }
    to.pieces = c.pieces;
    to.refs = c.refs;
  }
  cell end_cell() const {
    // One place for each, so that no index is left to the solver.
    if (next_cell == 2) {
      write(cells[2]);
    } else {
      assert(next_cell == 3);
      write(cells[3]);
    }
    return {next_cell++};
  }
};
builder begin_cell() {
  return {};
}

/// The state as it was, and what the rules say of the order. ///
struct Before {
  num root, used, held, null_root, null_next, epoch, owed, floor;
  int frontier, anchors, config, vk;
} was;

num amount_out() {
  return in.order == kPayment ? out.coins[0] : 0;
}
num owed_after() {
  switch (in.order) {
    case kDeposit:
      return pool_rules::sum(was.owed, out.coins[0]);
    case kPayment:
      return pool_rules::paid(was.owed, out.coins[0], out.coins[1]);
    case kBack:
      return pool_rules::sum(was.owed, pool_rules::note(in.value, in.most));
    default:
      return was.owed;
  }
}
bool funded() {
  return rule(pool_rules::funded(in.value, in.order == kDeposit ? out.coins[0] : 0, in.most));
}
bool room() {
  return rule(pool_rules::room(was.used, in.order == kDeposit ? 1 : 3, was.held, in.order == kPayment ? 1 : 0));
}
bool is_backed() {
  return rule(pool_rules::backed(in.balance, in.most, owed_after(), was.floor));
}
bool payable() {
  return rule(pool_rules::payable(was.owed, out.coins[0], out.coins[1], in.forward));
}

// The contract stops. Every reason that is about money or leaves is one of the rules, and the
// contract never finds its own state unreadable.
void refuse(num code) {
  bool may_be_short = in.order == kDeposit || in.order == kTransfer || in.order == kPayment || in.order == kTopUp;
  assert(code != 203 || (may_be_short && !funded()));
  assert(code != 190 || !room());
  assert(code != 204 || !is_backed());
  assert((code != 243 && code != 244) || !payable());
  assert(code != 242 || out.coins[1] != in.agreed);
  assert(code != 202 || !in.knows_amount);
  assert(code != 191 || was.held == 0);
  assert(code != 180 && code != 181 && code != 182);
  assert(code != 201 || in.order == kUnknown);
  // There is no other reason.
  assert(code == 1 || code == 190 || code == 191 || (code >= 200 && code <= 204) || code == 230 || code == 237 ||
         (code >= 242 && code <= 245));
  // Nothing of the pool is spent on a message that it does not know.
  assert(!out.accepted || out.authentic);
  __ESBMC_assume(false);
}
void throw_unless(num code, num condition) {
  if (!condition) {
    refuse(code);
  }
}
void throw_if(num code, num condition) {
  if (condition) {
    refuse(code);
  }
}
void throw_now(num code) {
  refuse(code);
}
void may_refuse() {
  if (nondet_bool()) {
    refuse(1);
  }
}

/// The node. ///
struct balance_results {
  num v0;
};
balance_results get_balance() {
  return {in.balance};
}
num get_compute_fee(num workchain, num gas) {
  assert(workchain == 0 && (out.asked == 0 || out.asked == gas));
  out.asked = gas;
  return in.most;
}
void set_gas_limit(num gas) {
  out.limit = gas;
}
void accept_message() {
  assert(out.authentic && !out.accepted);
  out.accepted = true;
}
num now() {
  return in.now;
}
cell get_data() {
  return {kState};
}
cell written;
void set_data(cell c) {
  assert(!out.written);
  out.written = true;
  written = c;
}
struct sizes {
  num v0, v1, v2;
};
sizes compute_data_size(cell c, int) {
  assert(c.id == out.body);
  return {7, 11, 0};
}
num get_forward_fee(num workchain, num bits, num cells_) {
  assert(workchain == 0 && bits == 11 && cells_ == 7);
  return in.forward;
}
void raw_reserve(num amount, num mode) {
  assert(!out.reserved && !out.sent && mode == 0);
  out.reserved = true;
  out.reserve = amount;
}
void send_raw_message(cell c, num mode) {
  assert(!out.sent && out.reserved);
  out.sent = true;
  out.outgoing = c.id;
  out.mode = mode;
}

/// The notes, the tree and the proofs. ///
struct tuple {};
cell frontier_store_build(cell frontier) {
  return frontier;
}
cell frontier_store_parse(cell store) {
  return store;
}
num output_data_hash(cell data) {
  return data.id;
}
num note_body_commitment(num owner, num amount, num data) {
  assert(owner == out.owner && data == (in.order == kDeposit ? out.data[0] : out.recovery_data));
  out.note = amount;
  out.bodies[0] = below(kWord);
  return out.bodies[0];
}
num note_commitment(num body, num index) {
  assert(out.appended < 3 && body == out.bodies[static_cast<int>(out.appended)] && "the note of the leaf");
  out.leaf_at = index;
  out.leaf = below(kWord);
  return out.leaf;
}
struct frontier_append_results {
  cell v0;
  num v1;
};
frontier_append_results frontier_append(cell frontier, num index, num leaf) {
  assert(out.preserved);
  assert(frontier.id == (out.appended ? out.frontier : was.frontier));
  assert(index == was.used + out.appended && leaf == out.leaf && out.leaf_at == index);
  out.appended++;
  cell now_ = other();
  out.frontier = now_.id;
  out.root = below(kWord);
  return {now_, out.root};
}
struct anchors_preserve_results {
  cell v0;
  num v1;
};
anchors_preserve_results anchors_preserve(cell anchors, num used, num root, num, num epoch) {
  assert(!out.preserved && !out.appended);
  assert(anchors.id == was.anchors && used == was.used && root == was.root && epoch == was.epoch);
  out.preserved = true;
  cell now_ = other();
  out.anchors = now_.id;
  out.epoch = below(kLeaves);
  return {now_, out.epoch};
}
num require_canonical(num n) {
  may_refuse();
  return n;
}
struct proof_bundle_parse_results {
  num v0, v1, v2;
  cell v3, v4;
};
proof_bundle_parse_results proof_bundle_parse(cell) {
  may_refuse();
  out.nullifier[0] = below(kWord);
  out.nullifier[1] = below(kWord);
  out.anchor_root = below(kWord);
  return {out.anchor_root, out.nullifier[0], out.nullifier[1], other(), other()};
}
struct note_bodies_parse_results {
  num v0, v1, v2;
};
note_bodies_parse_results note_bodies_parse(cell) {
  may_refuse();
  for (int i = 0; i < 3; i++) {
    out.bodies[i] = below(kWord);
  }
  return {out.bodies[0], out.bodies[1], out.bodies[2]};
}
struct groth16_proof_parse_results {
  slice v0, v1;
};
groth16_proof_parse_results groth16_proof_parse(cell) {
  may_refuse();
  return {};
}
struct output_bundle_parse_results {
  num v0;
  cell v1, v2, v3, v4;
};
output_bundle_parse_results output_bundle_parse(cell) {
  may_refuse();
  out.owner = below(kWord);
  cell data = other();
  out.recovery_data = data.id;
  cell first = other(), second = other(), third = other();
  out.data[0] = first.id;
  out.data[1] = second.id;
  out.data[2] = third.id;
  return {out.owner, first, second, third, data};
}
struct auth_bundle_parse_results {
  cell v0, v1, v2, v3;
};
auth_bundle_parse_results auth_bundle_parse(cell) {
  may_refuse();
  cell key_0 = other(), signature_0 = other(), key_1 = other(), signature_1 = other();
  out.keys[0] = key_0.id;
  out.keys[1] = signature_0.id;
  out.keys[2] = key_1.id;
  out.keys[3] = signature_1.id;
  return {key_0, signature_0, key_1, signature_1};
}
struct witness_bundle_parse_results {
  cell v0, v1;
};
witness_bundle_parse_results witness_bundle_parse(cell) {
  may_refuse();
  return {other(), other()};
}
void check_intent_validity(num until, num at) {
  assert(at == in.now && until == out.word[5]);
  may_refuse();
}
num config_has_denomination(cell config, num amount) {
  assert(config.id == was.config && amount == out.coins[0]);
  return in.knows_amount ? -1 : 0;
}
struct config_parse_results {
  num v0, v1, v2, v3, v4;
  cell v5;
};
config_parse_results config_parse(cell config) {
  assert(config.id == was.config);
  return {below(kWord), below(kWord), below(kWord), in.agreed, below(17), other()};
}
tuple public_inputs_of(num root, num first, num second, num body_0, num body_1, num body_2, cell data_0, cell data_1,
                       cell data_2, cell key_0, cell key_1, num amount, num fee, slice recipient, num until, num owner,
                       cell recovery_data, num digest) {
  may_refuse();
  assert(first == out.nullifier[0] && second == out.nullifier[1]);
  assert(root == out.anchor_root && until == out.word[5]);
  assert(body_0 == out.bodies[0] && body_1 == out.bodies[1] && body_2 == out.bodies[2]);
  assert(data_0.id == out.data[0] && data_1.id == out.data[1] && data_2.id == out.data[2]);
  assert(key_0.id == out.keys[0] && key_1.id == out.keys[2]);
  // What the proof is about is what is paid and to whom.
  assert(amount == out.coins[0] && fee == out.coins[1] && recipient.at == out.recipient);
  assert(owner == out.owner && recovery_data.id == out.recovery_data);
  out.digest = digest;
  return {};
}
num public_input_at(tuple, num index) {
  return 1000 + index;
}
void anchor_require_valid(cell anchors, num kind, num id, num proved, num root, num at) {
  assert(kind == out.word[3] && id == out.word[4] && proved == out.anchor_root && "the anchor of the proof");
  assert(anchors.id == was.anchors && root == was.root && at == in.now);
  may_refuse();
  out.anchored = true;
}
struct imt_insert_results {
  num v0, v1;
};
imt_insert_results imt_insert(num root, num next, num nullifier, cell) {
  may_refuse();
  assert(out.inserted < 2 && nullifier == out.nullifier[static_cast<int>(out.inserted)]);
  assert(root == (out.inserted ? out.null_root : was.null_root) &&
         next == (out.inserted ? out.null_next : was.null_next));
  out.inserted++;
  out.null_root = below(kWord);
  __ESBMC_assume(next < kLeaves);
  out.null_next = next + 1;
  return {out.null_root, out.null_next};
}
struct authorize_intent_results {
  num v0, v1;
};
authorize_intent_results authorize_intent(cell key_0, cell signature_0, cell key_1, cell signature_1, num digest) {
  assert(key_0.id == out.keys[0] && signature_0.id == out.keys[1] && key_1.id == out.keys[2] &&
         signature_1.id == out.keys[3]);
  may_refuse();
  assert(digest == out.digest);
  out.authorized = true;
  return {below(kWord), below(kWord)};
}
void groth16_require_valid(cell vk, slice, slice, slice, tuple) {
  assert(vk.id == was.vk);
  may_refuse();
  out.proved = true;
}
cell payout_record(num digest, num recovery, num recipient, num owner, cell recovery_data) {
  // The places of the two hashes among the public inputs.
  assert(recovery == 1016 && recipient == 1013);
  assert(digest == out.digest && owner == out.owner && recovery_data.id == out.recovery_data);
  return other();
}
cell payout_body(num digest, cell) {
  assert(digest == out.digest);
  cell body = other();
  out.body = body.id;
  return body;
}
cell recovery_original_body(slice) {
  may_refuse();
  return other();
}
struct recovery_parse_payout_results {
  num v0, v1, v2, v3, v4;
  cell v5;
};
recovery_parse_payout_results recovery_parse_payout(cell) {
  may_refuse();
  out.owner = below(kWord);
  cell data = other();
  out.recovery_data = data.id;
  for (int i = 0; i < 4; i++) {
    out.returned[i] = below(kWord);
  }
  return {out.returned[0], out.returned[1], out.returned[2], out.returned[3], out.owner, data};
}
void recovery_require_authentic(slice sender, num query, num digest, num recovery, num recipient, num owner,
                                cell recovery_data) {
  assert(query == out.returned[0] && digest == out.returned[1] && recovery == out.returned[2] &&
         recipient == out.returned[3]);
  assert(sender.at == out.recipient && owner == out.owner && recovery_data.id == out.recovery_data);
  may_refuse();
  out.authentic = true;
}

void handle_deposit(num, slice);
void handle_transact(num, slice);
void handle_reserve_topup(num, slice);
void handle_bounce(num, slice, slice);

/// The contract. ///
#include <pool.inc>

/// What holds of every order. ///
void start(Order order) {
  in.order = order;
  in.value = below(kAmount);
  in.balance = below(kAmount);
  in.most = below(kWord);
  in.forward = below(kWord);
  in.agreed = below(kAmount);
  in.now = below(kLeaves);
  in.knows_amount = nondet_bool();
  // The value is in the balance.
  __ESBMC_assume(in.value <= in.balance);
  was = {below(kWord),
         below(kLeaves + 1),
         below(kLeaves),
         below(kWord),
         below(kLeaves + 1),
         below(kLeaves),
         below(kAmount),
         below(kAmount),
         11,
         12,
         13,
         14};
  // The contract writes no other state.
  __ESBMC_assume(was.used + was.held <= kLeaves);
  cells[kState] = {{{1397773873, 32},
                    {1, 16},
                    {was.root, 256},
                    {was.used, 64},
                    {was.held, 32},
                    {was.null_root, 256},
                    {was.null_next, 64},
                    {was.epoch, 32},
                    {was.owed, kCoins},
                    {was.floor, kCoins}},
                   {was.frontier, was.anchors, was.config, was.vk},
                   10,
                   4};
}

bool holds(const Content& c, int at, num n, int width) {
  return at < c.pieces && c.piece[at].width == width && c.piece[at].n == n;
}

void is_state(const Content& s, num leaves, num held, bool moves) {
  assert(s.pieces == 10 && s.refs == 4);
  assert(holds(s, 0, 1397773873, 32) && holds(s, 1, 1, 16));
  assert(holds(s, 2, leaves ? out.root : was.root, 256));
  assert(holds(s, 3, was.used + leaves, 64));
  assert(holds(s, 4, held, 32));
  assert(holds(s, 5, moves ? out.null_root : was.null_root, 256));
  assert(holds(s, 6, moves ? out.null_next : was.null_next, 64));
  assert(holds(s, 7, leaves ? out.epoch : was.epoch, 32));
  assert(holds(s, 8, owed_after(), kCoins));
  assert(holds(s, 9, was.floor, kCoins));
  assert(s.ref[0] == (leaves ? out.frontier : was.frontier) && s.ref[1] == (leaves ? out.anchors : was.anchors));
  assert(s.ref[2] == was.config && s.ref[3] == was.vk);
}

void ends() {
  assert(in.order != kUnknown);
  bool hard_case = false;
#ifdef REACHABLE
  hard_case = true;
#endif
  bool moves = in.order == kTransfer || in.order == kPayment;
  u128 note = in.order == kBack ? pool_rules::note(in.value, in.most) : 0;
  num leaves = in.order == kDeposit ? 1 : moves ? 3 : note ? 1 : 0;
  num held = was.held + (in.order == kPayment) - (in.order == kBack);

  assert(out.written == (in.order == kDeposit || moves || in.order == kBack));
  assert(out.accepted == (in.order == kBack));
  assert(out.sent == (in.order == kPayment) && out.reserved == out.sent);
  assert(out.appended == leaves);
  // The gas that is paid for is the gas that can be used.
  bool limited = in.order != kStray && in.order != kPlain;
  assert(!limited || (out.limit == out.asked && out.limit > 0));
  if (in.order != kBack && limited) {
    assert(funded());
  }
  if (in.order == kDeposit || moves) {
    assert(room() && is_backed());
  }
  if (in.order == kBack) {
    assert(was.held > 0 && (!note || is_backed()));
  }
  // A note is worth what is owed for it.
  assert(in.order != kDeposit || (in.knows_amount && out.note == out.coins[0]));
  assert(!note || out.note == static_cast<num>(note));
  if (moves) {
    assert(out.anchored && out.authorized && out.proved && out.inserted == 2);
  }
  if (in.order == kPayment) {
    assert(payable() && in.knows_amount && out.coins[1] == in.agreed);
    assert(out.reserve == owed_after() + was.floor && out.mode == 17);
    // The message is made first and the state after it.
    assert(out.outgoing == 2 && written.id == 3);
    const Content& m = cells[2];
    assert(m.pieces == 9 && m.refs == 1 && m.ref[0] == out.body);
    assert(holds(m, 0, 24, 6) && holds(m, 1, out.recipient, kAddress) && holds(m, 2, out.coins[0], kCoins));
    assert(holds(m, 3, 0, 1) && holds(m, 4, 3, kCoins) && holds(m, 5, 0, kCoins) && holds(m, 6, 0, 96));
    assert(holds(m, 7, 0, 1) && holds(m, 8, 1, 1));
  }
  if (out.written) {
    assert(written.id == 2 || (in.order == kPayment && written.id == 3));
    if (written.id == 2) {
      is_state(cells[2], leaves, held, moves);
    } else {
      is_state(cells[3], leaves, held, moves);
    }
  }
  assert(!hard_case);
}

void run(Order order) {
  start(order);
  in.op = below(kLeaves);
  bool deposits = in.op == op_deposit(), moves = in.op == op_transact(), tops_up = in.op == op_reserve_topup();
  __ESBMC_assume(deposits == (order == kDeposit) && moves == (order == kTransfer || order == kPayment) &&
                 tops_up == (order == kTopUp));
  recv_internal(in.value, {kFull}, {kBody});
  ends();
}

extern "C" void deposit() {
  run(kDeposit);
}
extern "C" void transfer() {
  run(kTransfer);
}
extern "C" void payment() {
  run(kPayment);
}
extern "C" void top_up() {
  run(kTopUp);
}
extern "C" void came_back() {
  run(kBack);
}
extern "C" void not_of_the_pool() {
  run(kStray);
}
extern "C" void no_order() {
  run(kPlain);
}
extern "C" void unknown_order() {
  run(kUnknown);
}
extern "C" void from_outside() {
  start(kUnknown);
  recv_external({});
  ends();
}
// What anybody can ask the contract.
extern "C" void answers() {
  start(kPlain);
  assert((backed() != 0) == rule(pool_rules::backed(in.balance, 0, was.owed, was.floor)));
  assert(native_liability() == was.owed && reserve_floor() == was.floor && reserved_recovery_leaves() == was.held);
}
