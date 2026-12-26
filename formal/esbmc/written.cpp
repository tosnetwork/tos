/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// How the node writes what a state is made of: the label of an edge of a dictionary, an amount, and the text that a
// cell is hashed as. The functions are the text of the node. What is written is kept as pieces, a number and its width.
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/encoding.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" int nondet_int();
extern "C" unsigned char nondet_uchar();
extern "C" bool nondet_bool();
extern "C" u128 nondet_u128();

inline void hard_case(bool now) {
#ifdef REACHABLE
  assert(!now && "reached");
#endif
}

constexpr int kPieces = 4;
struct Piece {
  u128 n;
  int width;
};
struct Written {
  Piece piece[kPieces];
  int count = 0;
  // The label itself, and how many of its bits were written after which piece.
  int label = -1, after = -1;
  int room;
  void put(u128 n, int width) {
    assert(count < kPieces && width >= 0 && width <= 128);
    piece[count].n = width == 128 ? n : n & ((u128{1} << width) - 1);
    piece[count].width = width;
    count++;
  }
};
inline bool wrote(const Written& w, int at, u128 n, int width) {
  return at < w.count && w.piece[at].width == width && w.piece[at].n == n;
}

// A label: its first bit, and how many bits from the first one on are the same.
struct Label {
  int len, run;
  bool bit;
} label;
struct VmError {
  int code;
  const char* why;
};
struct Excno {
  static const int cell_ov = 8;
};
namespace td {
using uint8 = std::uint8_t;
using uint16 = std::uint16_t;
inline int count_leading_zeroes32(std::uint32_t n) {
  int zeroes = 32;
  for (int i = 0; i < 32; i++) {
    if (n >> i & 1) {
      zeroes = 31 - i;
    }
  }
  return zeroes;
}
struct ConstBitPtr {
  bool operator*() const {
    return label.bit;
  }
};
namespace bitstring {
inline std::size_t bits_memscan(ConstBitPtr, std::size_t count, bool with) {
  assert(count == static_cast<std::size_t>(label.len) && with == label.bit);
  return static_cast<std::size_t>(label.run);
}
}  // namespace bitstring
// A number of up to 256 bits by its value and its length; nothing here depends on more of it.
struct BigInt256 {
  u128 n;
  int size;
  int bit_size(bool with_sign) const {
    assert(!with_sign);
    return size;
  }
};
}  // namespace td
namespace vm {
struct CellBuilder {
  Written w;
  CellBuilder& store_long(long long n, int width) {
    assert(width <= 64);
    w.put(static_cast<u128>(static_cast<__int128>(n)), width);
    return *this;
  }
  bool store_long_bool(long long n, int width) {
    store_long(n, width);
    return true;
  }
  bool store_int256_bool(const td::BigInt256& n, int width, bool with_sign) {
    assert(!with_sign && n.size <= width);
    w.put(n.n, width);
    return true;
  }
  int remaining_bits() const {
    return w.room;
  }
  CellBuilder& store_bits(td::ConstBitPtr, int len) {
    assert(w.label < 0);
    w.label = len;
    w.after = w.count;
    return *this;
  }
};
}  // namespace vm
#pragma push_macro("throw")
#define throw return;
using vm::CellBuilder;
#include <label.inc>
#pragma pop_macro("throw")
struct VarUInteger {
  int n, ln;
  bool store_integer_value(vm::CellBuilder& cb, const td::BigInt256& value) const;
};
#include <amount.inc>

extern "C" void a_label() {
  const int most = nondet_int();
  __ESBMC_assume(most >= 0 && most <= 1023);
  label = {nondet_int(), nondet_int(), nondet_bool()};
  __ESBMC_assume(label.len >= 0 && label.len <= most && label.run >= 0 && label.run <= label.len &&
                 (label.len == 0 || label.run > 0));
  // The number of bits that say any length up to `most`.
  const int width = nondet_int();
  __ESBMC_assume(width >= 0 && width <= 10 && most < 1 << width && (width == 0 || most >= 1 << (width - 1)));
  vm::CellBuilder cb;
  cb.w.room = 1023;
  append_dict_label(cb, {}, label.len, most);
  const Written& w = cb.w;
  const bool same = label.run == label.len;
  const int way = static_cast<int>(encoding_rules::label(same, label.len, width));
  hard_case(way == 1 && most == 256);
  if (way == 2) {
    assert(w.count == 2 && wrote(w, 0, 6 + label.bit, 3) && wrote(w, 1, label.len, width) && w.label < 0 &&
           "one bit and how many of it");
  } else {
    if (way == 1) {
      assert(wrote(w, 0, 2, 2) && wrote(w, 1, label.len, width) && "the length as a number");
    } else {
      assert(wrote(w, 0, 0, 1) && wrote(w, 1, ((u128{1} << label.len) - 1) << 1, label.len + 1) &&
             "the length in ones");
    }
    // The bits themselves, copied or as one bit repeated.
    const u128 all = label.len < 128 && label.bit ? (u128{1} << label.len) - 1 : 0;
    assert(((w.count == 2 && w.label == label.len && w.after == 2) ||
            (same && w.count == 3 && w.label < 0 && wrote(w, 2, all, label.len))) &&
           "the label after its length");
  }
}

extern "C" void an_amount() {
  // The three types of amounts in a state: how much rent was paid for, coins, and other currencies. Of the last only
  // the amounts of up to sixteen bytes are looked at.
  const int kind = nondet_int();
  __ESBMC_assume(kind >= 3 && kind <= 5);
  const VarUInteger type{kind == 3 ? 7 : kind == 4 ? 16 : 32, kind};
  const u128 n = nondet_u128();
  const int size = nondet_int();
  __ESBMC_assume(size >= 0 && size <= 128 && (size == 128 || n >> size == 0) && (size == 0 || n >> (size - 1) & 1));
  vm::CellBuilder cb;
  cb.w.room = 1023;
  const bool taken = type.store_integer_value(cb, {n, size});
  const int bytes = static_cast<int>(encoding_rules::bytes(size));
  hard_case(taken && bytes == 16);
  assert(taken == (bytes < type.n) && "which amounts are written");
  assert((!taken || (cb.w.count == 2 && wrote(cb.w, 0, bytes, type.ln) && wrote(cb.w, 1, n, 8 * bytes))) &&
         "the length in bytes, and the bytes");
}

/// The text of a cell ///
constexpr int kHash = 32, kCells = 4, kCopies = 6;
unsigned char data[128];
struct Copy {
  int to, what, from, size;
} copies[kCopies];
int copied = 0;
int text_size = -1;
char text[512];
namespace td {
struct Slice {
  // -1: the data of the cell; 0 to 3: the hash of a cell in it.
  std::int64_t what;
  std::size_t from, length;
  Slice data() const {
    return *this;
  }
  std::size_t size() const {
    return length;
  }
  Slice substr(std::size_t at, std::size_t size) const {
    assert(at + size <= length);
    return {what, from + at, size};
  }
  unsigned char operator[](std::size_t i) const {
    assert(what == -1 && i < length);
    return ::data[i];
  }
};
}  // namespace td
namespace std {
template <class T>
T min(T a, T b) {
  return b < a ? b : a;
}
// What is copied into the text is kept as where it comes from.
inline void memcpy(char* to, td::Slice slice, std::size_t size) {
  assert(size == slice.size());
  assert(copied < kCopies);
  copies[copied].to = static_cast<int>(to - text);
  copies[copied].what = static_cast<int>(slice.what);
  copies[copied].from = static_cast<int>(slice.from);
  copies[copied].size = static_cast<int>(slice.size());
  copied++;
}
}  // namespace std
struct CellHash {
  int what;
  td::Slice as_slice() const {
    return {what, 0, kHash};
  }
};
struct Inner {
  int which, depth;
  const Inner* operator->() const {
    return this;
  }
  std::uint16_t get_depth(int) const {
    return static_cast<std::uint16_t>(depth);
  }
  CellHash get_hash(int) const {
    return {which};
  }
};
struct Cell {
  enum class SpecialType { Ordinary, PrunnedBranch, Library, MerkleProof, MerkleUpdate };
};
struct Mask {
  int none;
  Mask apply(int) const {
    return *this;
  }
  int get_mask() const {
    return 0;
  }
};
namespace digest {
struct SHA256 {
  void feed(const char* from, int size) {
    assert(from == text && text_size < 0);
    text_size = size;
  }
  void extract(td::Slice) {
  }
};
}  // namespace digest
// The members are in an order that leaves no room between them, for which the solvers have no type.
struct Checker {
  static constexpr int max_level = 3;
  td::Slice data_;
  int is_special_;
  Cell::SpecialType type_;
  Inner refs_[kCells];
  int refs_cnt_, bit_length_;
  Mask level_mask_;
  int none;
  CellHash hash_[max_level + 1];
  void compute_hash(int level, int last_computed_hash) {
    int pointer = 0;
    char* const data_to_hash = text;
#include <hashed.inc>
  }
};

extern "C" void a_text() {
  Checker c;
  c.type_ = nondet_bool() ? Cell::SpecialType::Ordinary : Cell::SpecialType::Library;
  c.is_special_ = c.type_ != Cell::SpecialType::Ordinary;
  c.refs_cnt_ = nondet_int();
  c.bit_length_ = nondet_int();
  __ESBMC_assume(c.refs_cnt_ >= 0 && c.refs_cnt_ <= kCells && c.bit_length_ >= 0 && c.bit_length_ <= 1023);
  for (int i = 0; i < kCells; i++) {
    c.refs_[i] = {i, static_cast<std::uint16_t>(nondet_uint())};
  }
  for (int i = 0; i < 128; i++) {
    data[i] = nondet_uchar();
  }
  const int whole = c.bit_length_ / 8, over = c.bit_length_ % 8;
  c.data_ = {-1, 0, static_cast<std::size_t>(whole + (over != 0))};
  // The level at which a cell that holds no pruned one is hashed, and nothing was hashed before.
  c.compute_hash(Checker::max_level, -1);
  hard_case(c.refs_cnt_ == kCells && over == 3);

  const auto byte = [](int at) { return static_cast<unsigned char>(text[at]); };
  assert(byte(0) == encoding_rules::first(c.refs_cnt_, c.is_special_) && "the first byte");
  assert(byte(1) == encoding_rules::second(c.bit_length_) && "the second byte");
  assert(copied == 1 + c.refs_cnt_ && copies[0].to == 2 && copies[0].what == -1 && copies[0].from == 0 &&
         copies[0].size == whole && "the whole bytes of the data");
  int at = 2 + whole;
  if (over != 0) {
    // The bits that are left, a one, and noughts.
    const unsigned kept = data[whole] >> (8 - over);
    assert(byte(at) == ((kept << 1 | 1) << (7 - over)) && "the last bits are filled up");
    at++;
  }
  for (int i = 0; i < kCells; i++) {
    if (i < c.refs_cnt_) {
      assert(byte(at + 2 * i) == c.refs_[i].depth >> 8 && byte(at + 2 * i + 1) == (c.refs_[i].depth & 255) &&
             "how deep the cells in it are");
      const Copy& h = copies[1 + i];
      assert(h.what == i && h.from == 0 && h.size == kHash && h.to == at + 2 * c.refs_cnt_ + kHash * i &&
             "the hashes of the cells in it");
    }
  }
  assert(text_size == at + (2 + kHash) * c.refs_cnt_ && "nothing more is hashed");
}
