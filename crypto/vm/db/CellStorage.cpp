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
#include <block-auto.h>

#include "td/utils/Parser.h"
#include "td/utils/base64.h"
#include "td/utils/tl_helpers.h"
#include "td/utils/tl_parsers.h"
#include "vm/boc.h"
#include "vm/db/CellStorage.h"
#include "vm/db/DynamicBagOfCellsDb.h"

namespace vm {
namespace {

class RefcntCellStorer {
 public:
  RefcntCellStorer(td::int32 refcnt, const td::Ref<DataCell> &cell, bool as_boc, int max_level = vm::Cell::max_level)
      : refcnt_(refcnt), cell_(cell), as_boc_(as_boc), max_level_(max_level) {
    CHECK(!as_boc_ || max_level_ == vm::Cell::max_level);
  }

  template <class StorerT>
  void store(StorerT &storer) const {
    TD_PERF_COUNTER(cell_store);
    using td::store;
    if (as_boc_) {
      td::int32 tag = -1;
      store(tag, storer);
      store(refcnt_, storer);
      td::BufferSlice data = vm::std_boc_serialize(cell_).move_as_ok();
      storer.store_slice(data);
      return;
    }
    CHECK(refcnt_ > 0);
    store(refcnt_, storer);
    CHECK(cell_.not_null())
    if (max_level_ == vm::Cell::max_level) {
      store(*cell_, storer);
    } else {
      auto level_mask = cell_->get_level_mask().apply(max_level_);
      storer.template store_binary<td::uint8>(
          static_cast<unsigned char>(cell_->get_refs_cnt() + 8 * cell_->is_special() + 32 * level_mask.get_mask()));
      auto d2 = static_cast<unsigned char>((cell_->get_bits() / 8) * 2);
      if ((cell_->get_bits() & 7) != 0) {
        d2 = static_cast<unsigned char>(d2 + 1);
      }
      storer.template store_binary<td::uint8>(d2);
      storer.store_slice(td::Slice(cell_->get_data(), (cell_->get_bits() + 7) / 8));
    }

    for (unsigned i = 0; i < cell_->size_refs(); i++) {
      auto cell = cell_->get_ref(i);
      auto level_mask =
          cell->get_level_mask().apply(max_level_ + (cell_->special_type() == CellTraits::SpecialType::MerkleProof ||
                                                     cell_->special_type() == CellTraits::SpecialType::MerkleUpdate));
      auto level = level_mask.get_level();
      td::uint8 x = static_cast<td::uint8>(level_mask.get_mask());
      storer.store_slice(td::Slice(&x, 1));
      for (unsigned level_i = 0; level_i <= level; level_i++) {
        if (!level_mask.is_significant(level_i)) {
          continue;
        }
        storer.store_slice(cell->get_hash(level_i).as_slice());
      }
      for (unsigned level_i = 0; level_i <= level; level_i++) {
        if (!level_mask.is_significant(level_i)) {
          continue;
        }
        td::uint8 depth_buf[Cell::depth_bytes];
        DataCell::store_depth(depth_buf, cell->get_depth(level_i));
        storer.store_slice(td::Slice(depth_buf, Cell::depth_bytes));
      }
    }
  }

 private:
  td::int32 refcnt_;
  td::Ref<DataCell> cell_;
  bool as_boc_;
  int max_level_;
};

class RefcntCellParser {
 public:
  RefcntCellParser(bool need_data) : need_data_(need_data) {
  }
  td::int32 refcnt;
  Ref<DataCell> cell;
  bool stored_boc_;

  template <class ParserT>
  void parse(ParserT &parser, ExtCellCreator &ext_cell_creator) {
    using ::td::parse;
    parse(refcnt, parser);
    stored_boc_ = false;
    if (refcnt == -1) {
      stored_boc_ = true;
      parse(refcnt, parser);
    }
    CHECK(refcnt > 0);
    if (!need_data_) {
      return;
    }
    auto status = [&]() -> td::Status {
      TRY_STATUS(parser.get_status());
      auto size = parser.get_left_len();
      td::Slice data = parser.template fetch_string_raw<td::Slice>(size);
      if (stored_boc_) {
        TRY_RESULT(boc, vm::std_boc_deserialize(data, false, true));
        TRY_RESULT(loaded_cell, boc->load_cell());
        cell = std::move(loaded_cell.data_cell);
        return td::Status::OK();
      }
      CellSerializationInfo info;
      auto cell_data = data;
      TRY_STATUS(info.init(cell_data, 0 /*ref_byte_size*/));
      data = data.substr(info.end_offset);

      Ref<Cell> refs[Cell::max_refs];
      for (int i = 0; i < info.refs_cnt; i++) {
        if (data.size() < 1) {
          return td::Status::Error("Not enough data");
        }
        Cell::LevelMask level_mask(data[0]);
        auto n = level_mask.get_hashes_count();
        auto end_offset = 1 + n * (Cell::hash_bytes + Cell::depth_bytes);
        if (data.size() < end_offset) {
          return td::Status::Error("Not enough data");
        }

        TRY_RESULT(ext_cell, ext_cell_creator.ext_cell(level_mask, data.substr(1, n * Cell::hash_bytes),
                                                       data.substr(1 + n * Cell::hash_bytes, n * Cell::depth_bytes)));
        refs[i] = std::move(ext_cell);
        CHECK(refs[i]->get_level() == level_mask.get_level());
        data = data.substr(end_offset);
      }
      if (!data.empty()) {
        return td::Status::Error("Too much data");
      }
      TRY_RESULT(data_cell, info.create_data_cell(cell_data, td::Span<Ref<Cell>>(refs, info.refs_cnt)));
      cell = std::move(data_cell);
      return td::Status::OK();
    }();
    if (status.is_error()) {
      parser.set_error(status.message().str());
      return;
    }
  }

 private:
  bool need_data_;
};
}  // namespace

CellLoader::CellLoader(std::shared_ptr<KeyValueReader> reader, std::function<void(const LoadResult &)> on_load_callback)
    : reader_(std::move(reader)), on_load_callback_(std::move(on_load_callback)) {
  CHECK(reader_);
}

td::Result<CellLoader::LoadResult> CellLoader::load(td::Slice hash, bool need_data, ExtCellCreator &ext_cell_creator) {
  //LOG(ERROR) << "Storage: load cell " << hash.size() << " " << td::base64_encode(hash);
  TD_PERF_COUNTER(cell_load);
  std::string serialized;
  TRY_RESULT(get_status, reader_->get(hash, serialized));
  if (get_status != KeyValue::GetStatus::Ok) {
    DCHECK(get_status == KeyValue::GetStatus::NotFound);
    return LoadResult{};
  }
  if (serialized.empty()) {
    return LoadResult{};
  }
  TRY_RESULT(res, load(hash, serialized, need_data, ext_cell_creator));
  if (on_load_callback_) {
    on_load_callback_(res);
  }
  return res;
}

td::Result<std::vector<CellLoader::LoadResult>> CellLoader::load_bulk(td::Span<td::Slice> hashes, bool need_data,
                                                                      ExtCellCreator &ext_cell_creator) {
  std::vector<std::string> values;
  TRY_RESULT(get_statuses, reader_->get_multi(hashes, &values));
  std::vector<LoadResult> res;
  res.reserve(hashes.size());
  for (size_t i = 0; i < hashes.size(); i++) {
    auto get_status = get_statuses[i];
    if (get_status != KeyValue::GetStatus::Ok) {
      DCHECK(get_status == KeyValue::GetStatus::NotFound);
      res.push_back(LoadResult{});
      continue;
    }
    TRY_RESULT(load_res, load(hashes[i], values[i], need_data, ext_cell_creator));
    if (on_load_callback_) {
      on_load_callback_(load_res);
    }
    res.push_back(std::move(load_res));
  }
  return res;
}

td::Result<CellLoader::LoadResult> CellLoader::load(td::Slice hash, td::Slice value, bool need_data,
                                                    ExtCellCreator &ext_cell_creator) {
  LoadResult res;
  res.status = LoadResult::Ok;

  RefcntCellParser refcnt_cell(need_data);
  td::TlParser parser(value);
  refcnt_cell.parse(parser, ext_cell_creator);
  TRY_STATUS(parser.get_status());

  res.refcnt_ = refcnt_cell.refcnt;
  res.cell_ = std::move(refcnt_cell.cell);
  res.stored_boc_ = refcnt_cell.stored_boc_;
  // Round 136 MEDIUM fix: enforce that the cell parsed out of the
  // RocksDB value actually hashes to the key it was stored under.
  // Pre-fix this CHECK was commented out, so a corrupted or
  // incorrectly-written CellDb record could silently substitute a
  // foreign cell for any block/state hash — DynamicBagOfCellsDbV2
  // would index the result by the loaded cell's own hash and
  // RootDb::get_block_state would wrap it without re-checking
  // root_hash, breaking the storage layer's integrity invariant.
  // Returning a structured Status::Error lets the caller surface
  // the corruption cleanly (validators FATAL on hydration mismatch
  // already; this matches that policy at the load boundary).
  //
  // need_data == false skips the cell-bytes parse; in that case
  // res.cell_ is null and the hash is not yet resolvable.
  if (res.cell_.not_null() && res.cell_->get_hash().as_slice() != hash) {
    return td::Status::Error(
        PSLICE() << "CellDb integrity error: cell parsed out of value "
                    "for key 0x"
                 << td::base64url_encode(hash)
                 << " hashes to 0x"
                 << td::base64url_encode(res.cell_->get_hash().as_slice())
                 << "; refusing to substitute a foreign cell");
  }

  return res;
}

td::Result<CellLoader::LoadResult> CellLoader::load_refcnt(td::Slice hash) {
  LoadResult res;
  std::string serialized;
  TRY_RESULT(get_status, reader_->get(hash, serialized));
  if (get_status != KeyValue::GetStatus::Ok) {
    DCHECK(get_status == KeyValue::GetStatus::NotFound);
    return res;
  }
  res.status = LoadResult::Ok;
  td::TlParser parser(serialized);
  td::parse(res.refcnt_, parser);
  if (res.refcnt_ == -1) {
    parse(res.refcnt_, parser);
  }
  CHECK(res.refcnt_ > 0);
  TRY_STATUS(parser.get_status());
  return res;
}

CellStorer::CellStorer(KeyValue &kv) : kv_(kv) {
}

td::Status CellStorer::erase(td::Slice hash) {
  return kv_.erase(hash);
}

std::string CellStorer::serialize_value(td::int32 refcnt, const td::Ref<DataCell> &cell, bool as_boc, int max_level) {
  return td::serialize(RefcntCellStorer(refcnt, cell, as_boc, max_level));
}

td::Status CellStorer::set(td::int32 refcnt, const td::Ref<DataCell> &cell, bool as_boc) {
  return kv_.set(cell->get_hash().as_slice(), serialize_value(refcnt, cell, as_boc));
}

bool CellStorer::same_streaming_cell(td::Slice existing, td::Slice incoming) {
  // The stored refcount belongs to this database. The importer's initial
  // count applies only to newly inserted cells.
  auto unpack = [](td::Slice &value, bool &as_boc) {
    constexpr size_t word = sizeof(td::int32);
    if (value.size() <= word) {
      return false;
    }
    as_boc = td::as<td::int32>(value.data()) == -1;
    if (as_boc) {
      value.remove_prefix(word);
    }
    if (value.size() <= word || td::as<td::int32>(value.data()) <= 0) {
      return false;
    }
    value.remove_prefix(word);
    return true;
  };
  bool existing_boc, incoming_boc;
  if (!unpack(existing, existing_boc) || !unpack(incoming, incoming_boc)) {
    return false;
  }
  if (existing_boc == incoming_boc) {
    return existing == incoming;
  }
  // Compression-depth policy may have stored the existing cell as a BoC.
  // Compare its canonical cell and child descriptors to the raw record.
  auto encoded = existing_boc ? existing : incoming;
  BagOfCells boc;
  auto consumed = boc.deserialize(encoded, 1);
  if (consumed.is_error() || static_cast<size_t>(consumed.ok()) != encoded.size() || boc.get_root_count() != 1) {
    return false;
  }
  auto loaded = boc.get_root_cell()->load_cell();
  if (loaded.is_error()) {
    return false;
  }
  auto raw = serialize_value(1, loaded.ok().data_cell, false);
  return td::Slice(raw).substr(sizeof(td::int32)) == (existing_boc ? incoming : existing);
}

td::Status CellStorer::store_cell_streaming(td::Slice hash, td::Slice serialized_cell_bytes) {
  // Per-cell streaming write used by the state-sync importer. We do
  // not walk children and we do not delegate to DynamicBagOfCellsDb;
  // the importer is responsible for ensuring every referenced child
  // hash is also written before the importer hands the resulting root
  // to the rest of the system.
  //
  // Idempotency / collision detection: read the existing value (if
  // any). If absent -> append the write to the current batch. If
  // present and equal -> OK without writing. If present but different
  // -> fail closed so the importer aborts.
  //
  // The extra read costs roughly one RocksDB point lookup per cell.
  // For state-sync that is bounded by the source bandwidth and is
  // acceptable; an in-memory bloom / LRU dedupe can be layered on top
  // later without changing this method's contract.
  std::string existing;
  TRY_RESULT(get_status, kv_.get(hash, existing));
  if (get_status == KeyValue::GetStatus::Ok) {
    if (same_streaming_cell(existing, serialized_cell_bytes)) {
      return td::Status::OK();
    }
    return td::Status::Error(PSLICE() << "cell hash collision: " << td::base64_encode(hash)
                                      << " already stored with different bytes (existing=" << existing.size()
                                      << "B, new=" << serialized_cell_bytes.size() << "B)");
  }
  return kv_.set(hash, serialized_cell_bytes);
}

td::Status CellStorer::store_cell_streaming(const td::Ref<DataCell> &cell) {
  if (cell.is_null()) {
    return td::Status::Error("store_cell_streaming: null cell");
  }
  // Refcount of 1 mirrors the value the existing dynamic-BoC path
  // writes for a freshly observed cell. The importer is expected to
  // run a refcount reconciliation pass after the streaming load
  // completes (Wave 4+); until then this represents "owned by the
  // freshly imported state root" exactly once.
  std::string serialized = serialize_value(/*refcnt=*/1, cell, /*as_boc=*/false);
  return store_cell_streaming(cell->get_hash().as_slice(), td::Slice(serialized));
}

td::Status CellStorer::merge(td::Slice hash, td::int32 refcnt_diff) {
  return kv_.merge(hash, serialize_refcnt_diffs(refcnt_diff));
}

void CellStorer::merge_value_and_refcnt_diff(std::string &left, td::Slice right) {
  if (right.empty()) {
    return;
  }
  CHECK(left.size() > 4);
  CHECK(right.size() == 4);

  td::int32 left_refcnt = td::as<td::int32>(left.data());
  size_t shift = 0;
  if (left_refcnt == -1) {
    CHECK(left.size() >= 8);
    left_refcnt = td::as<td::int32>(left.data() + 4);
    shift = 4;
  }
  td::int32 right_refcnt_diff = td::as<td::int32>(right.data());
  td::int32 new_refcnt = left_refcnt + right_refcnt_diff;
  CHECK(new_refcnt > 0);
  td::as<td::int32>(left.data() + shift) = new_refcnt;
}
void CellStorer::merge_refcnt_diffs(std::string &left, td::Slice right) {
  if (right.empty()) {
    return;
  }
  if (left.empty()) {
    left = right.str();
    return;
  }
  CHECK(left.size() == 4);
  CHECK(right.size() == 4);
  td::int32 left_refcnt_diff = td::as<td::int32>(left.data());
  td::int32 right_refcnt_diff = td::as<td::int32>(right.data());
  td::int32 total_refcnt_diff = left_refcnt_diff + right_refcnt_diff;
  td::as<td::int32>(left.data()) = total_refcnt_diff;
}

std::string CellStorer::serialize_refcnt_diffs(td::int32 refcnt_diff) {
  TD_PERF_COUNTER(cell_store_refcnt_diff);
  std::string s(4, 0);
  td::as<td::int32>(s.data()) = refcnt_diff;
  return s;
}

td::Status CellStorer::apply_diff(const Diff &diff) {
  switch (diff.type) {
    case Diff::Set:
      return kv_.set(diff.key.as_slice(), diff.value);
    case Diff::Erase:
      return kv_.erase(diff.key.as_slice());
    case Diff::Merge:
      return kv_.merge(diff.key.as_slice(), diff.value);
    default:
      UNREACHABLE();
  }
}
td::Status CellStorer::apply_meta_diff(const MetaDiff &diff) {
  switch (diff.type) {
    case MetaDiff::Set:
      CHECK(diff.key.size() != CellTraits::hash_bytes);
      CHECK(!diff.value.empty());
      return kv_.set(diff.key, diff.value);
    case MetaDiff::Erase:
      CHECK(diff.key.size() != CellTraits::hash_bytes);
      CHECK(diff.value.empty());
      return kv_.erase(diff.key);
    default:
      UNREACHABLE();
  }
}
}  // namespace vm
