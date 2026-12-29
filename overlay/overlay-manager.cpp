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
#include <vector>

#include "adnl/utils.hpp"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"
#include "td/actor/actor.h"
#include "td/actor/common.h"
#include "td/actor/coro_utils.h"
#include "td/db/RocksDb.h"
#include "td/utils/Random.h"
#include "td/utils/Status.h"
#include "td/utils/buffer.h"
#include "td/utils/overloaded.h"
#include "td/utils/port/Poll.h"

#include "overlay-manager.h"
#include "overlay.h"

namespace tos {

namespace overlay {

void OverlayManager::RequestBuffer::evict_oldest() {
  if (requests.empty()) {
    return;
  }

  auto &oldest = requests.front();
  if (oldest.promise.has_value()) {
    oldest.promise->set_error(
        td::Status::Error(ErrorCode::protoviolation, PSTRING() << "bad overlay_id " << oldest.overlay_id));
  }

  OverlayBufferKey key{oldest.dst, oldest.overlay_id};

  auto head_it = overlay_heads.find(key);
  if (head_it != overlay_heads.end() && head_it->second == requests.begin()) {
    if (oldest.next_for_overlay != requests.end()) {
      overlay_heads[key] = oldest.next_for_overlay;
    } else {
      overlay_heads.erase(head_it);
    }
  }

  total_data_size -= oldest.data.size();
  total_packets--;
  requests.pop_front();
}

void OverlayManager::RequestBuffer::add_request(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                OverlayIdShort overlay_id, td::BufferSlice data,
                                                std::optional<td::Promise<adnl::AdnlQueryAnswer>> promise) {
  OverlayBufferKey key{dst, overlay_id};

  requests.push_back(BufferedRequest{src, dst, overlay_id, std::move(data), std::move(promise), requests.end()});
  auto new_req_it = std::prev(requests.end());

  auto head_it = overlay_heads.find(key);
  if (head_it != overlay_heads.end()) {
    auto it = head_it->second;
    while (it->next_for_overlay != requests.end()) {
      it = it->next_for_overlay;
    }
    it->next_for_overlay = new_req_it;
  } else {
    overlay_heads[key] = new_req_it;
  }

  total_data_size += new_req_it->data.size();
  total_packets++;
}

std::vector<OverlayManager::BufferedRequest> OverlayManager::RequestBuffer::extract_for_overlay(
    adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id) {
  OverlayBufferKey key{local_id, overlay_id};
  std::vector<BufferedRequest> result;

  auto head_it = overlay_heads.find(key);
  if (head_it == overlay_heads.end()) {
    return result;
  }

  std::vector<std::list<BufferedRequest>::iterator> to_remove;
  auto it = head_it->second;
  while (it != requests.end()) {
    auto next = it->next_for_overlay;
    BufferedRequest req;
    req.src = it->src;
    req.dst = it->dst;
    req.overlay_id = it->overlay_id;
    req.data = std::move(it->data);
    req.promise = std::move(it->promise);
    req.next_for_overlay = requests.end();

    total_data_size -= req.data.size();
    total_packets--;
    result.push_back(std::move(req));
    to_remove.push_back(it);
    it = next;
  }

  for (auto it : to_remove) {
    requests.erase(it);
  }

  overlay_heads.erase(head_it);
  return result;
}

void OverlayManager::update_dht_node(td::actor::ActorId<dht::Dht> dht) {
  dht_node_ = dht;
  for (auto &X : overlays_) {
    for (auto &Y : X.second) {
      td::actor::send_closure(Y.second.overlay, &Overlay::update_dht_node, dht);
    }
  }
}

void OverlayManager::register_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                      OverlayMemberCertificate cert, td::actor::ActorOwn<Overlay> overlay,
                                      td::uint64 owner_number) {
  const auto *running = find_overlay(local_id, overlay_id);
  if (running != nullptr && running->owner_number > owner_number) {
    VLOG(OVERLAY_NOTICE) << this << ": overlay " << overlay_id << "@" << local_id << " of owner " << owner_number
                         << " comes too late, owner " << running->owner_number << " has it";
    return;
  }
  auto it = overlays_.find(local_id);
  VLOG(OVERLAY_INFO) << this << ": registering overlay " << overlay_id << "@" << local_id;
  if (it == overlays_.end()) {
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id,
                            adnl::Adnl::int_to_bytestring(tos_api::overlay_message::ID),
                            std::make_unique<AdnlCallback>(actor_id(this)));
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id,
                            adnl::Adnl::int_to_bytestring(tos_api::overlay_query::ID),
                            std::make_unique<AdnlCallback>(actor_id(this)));
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id,
                            adnl::Adnl::int_to_bytestring(tos_api::overlay_messageWithExtra::ID),
                            std::make_unique<AdnlCallback>(actor_id(this)));
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id,
                            adnl::Adnl::int_to_bytestring(tos_api::overlay_queryWithExtra::ID),
                            std::make_unique<AdnlCallback>(actor_id(this)));
  }
  overlays_[local_id][overlay_id] = OverlayDescription{std::move(overlay), std::move(cert), owner_number};

  auto buffered = buffered_requests_.extract_for_overlay(local_id, overlay_id);
  if (!buffered.empty()) {
    VLOG(OVERLAY_INFO) << this << ": flushing " << buffered.size() << " buffered requests for " << overlay_id << "@"
                       << local_id;
    for (auto &req : buffered) {
      if (req.promise.has_value()) {
        receive_query_ex(req.src, req.dst, std::move(req.data), std::move(req.promise.value()));
      } else {
        receive_message(req.src, req.dst, std::move(req.data));
      }
    }
  }

  if (!with_db_) {
    return;
  }
  auto P =
      td::PromiseCreator::lambda([id = overlays_[local_id][overlay_id].overlay.get()](td::Result<DbType::GetResult> R) {
        if (R.is_error()) {
          VLOG(OVERLAY_WARNING) << "Cannot read overlay discovery cache: " << R.move_as_error();
          return;
        }
        auto value = R.move_as_ok();
        if (value.status != td::KeyValue::GetStatus::Ok) {
          return;
        }
        auto decoded = fetch_tl_object<tos_api::overlay_db_nodes>(std::move(value.value), true);
        if (decoded.is_error()) {
          VLOG(OVERLAY_WARNING) << "Discarding invalid overlay discovery cache: " << decoded.move_as_error();
          return;
        }
        td::actor::send_closure(id, &Overlay::receive_nodes_from_db, std::move(decoded.move_as_ok()->nodes_));
      });
  auto key = create_hash_tl_object<tos_api::overlay_db_key_nodes>(local_id.bits256_value(), overlay_id.bits256_value());
  db_.get(key, std::move(P));
}

void OverlayManager::delete_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id) {
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    it->second.erase(overlay_id);
    if (it->second.size() == 0) {
      td::actor::send_closure(adnl_, &adnl::Adnl::unsubscribe, local_id,
                              adnl::Adnl::int_to_bytestring(tos_api::overlay_message::ID));
      td::actor::send_closure(adnl_, &adnl::Adnl::unsubscribe, local_id,
                              adnl::Adnl::int_to_bytestring(tos_api::overlay_query::ID));
      td::actor::send_closure(adnl_, &adnl::Adnl::unsubscribe, local_id,
                              adnl::Adnl::int_to_bytestring(tos_api::overlay_messageWithExtra::ID));
      td::actor::send_closure(adnl_, &adnl::Adnl::unsubscribe, local_id,
                              adnl::Adnl::int_to_bytestring(tos_api::overlay_queryWithExtra::ID));
      overlays_.erase(it);
    }
  }
}

OverlayManager::OverlayDescription *OverlayManager::find_overlay(adnl::AdnlNodeIdShort local_id,
                                                                 OverlayIdShort overlay_id) {
  auto it = overlays_.find(local_id);
  if (it == overlays_.end()) {
    return nullptr;
  }
  auto it2 = it->second.find(overlay_id);
  return it2 == it->second.end() ? nullptr : &it2->second;
}

OverlayManager::OverlayDescription *OverlayManager::find_overlay_of(adnl::AdnlNodeIdShort local_id,
                                                                    OverlayIdShort overlay_id,
                                                                    td::uint64 owner_number) {
  auto *running = find_overlay(local_id, overlay_id);
  return running != nullptr && running->owner_number == owner_number ? running : nullptr;
}

void OverlayManager::delete_numbered_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                             td::uint64 owner_number) {
  if (find_overlay_of(local_id, overlay_id, owner_number) != nullptr) {
    delete_overlay(local_id, overlay_id);
  }
}

void OverlayManager::create_public_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                           std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                           td::string scope) {
  create_public_overlay_ex(local_id, std::move(overlay_id), std::move(callback), std::move(rules), std::move(scope),
                           {});
}

void OverlayManager::create_public_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                              std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                              td::string scope, OverlayOptions opts) {
  CHECK(!dht_node_.empty());
  auto id = overlay_id.compute_short_id();
  const auto owner_number = opts.owner_number_;
  register_overlay(
      local_id, id, OverlayMemberCertificate{},
      Overlay::create_public(keyring_, adnl_, quic_, actor_id(this), dht_node_, local_id, std::move(overlay_id),
                             std::move(callback), std::move(rules), scope, std::move(opts)),
      owner_number);
}

void OverlayManager::create_private_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                            std::vector<adnl::AdnlNodeIdShort> nodes,
                                            std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                            std::string scope) {
  create_private_overlay_ex(local_id, std::move(overlay_id), std::move(nodes), std::move(callback), std::move(rules),
                            std::move(scope), {});
}

void OverlayManager::create_private_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                               std::vector<adnl::AdnlNodeIdShort> nodes,
                                               std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                               std::string scope, OverlayOptions opts) {
  auto id = overlay_id.compute_short_id();
  register_overlay(local_id, id, OverlayMemberCertificate{},
                   Overlay::create_private(keyring_, adnl_, quic_, actor_id(this), dht_node_, local_id,
                                           std::move(overlay_id), std::move(nodes), std::move(callback),
                                           std::move(rules), std::move(scope), std::move(opts)));
}

void OverlayManager::create_semiprivate_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                                std::vector<adnl::AdnlNodeIdShort> nodes,
                                                std::vector<PublicKeyHash> root_public_keys,
                                                OverlayMemberCertificate certificate,
                                                std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                                td::string scope, OverlayOptions opts) {
  auto id = overlay_id.compute_short_id();
  const auto owner_number = opts.owner_number_;
  const auto attach_member_certificate = opts.attach_member_certificate_;
  register_overlay(
      local_id, id, certificate,
      Overlay::create_semiprivate(keyring_, adnl_, quic_, actor_id(this), dht_node_, local_id, std::move(overlay_id),
                                  std::move(nodes), std::move(root_public_keys), certificate, std::move(callback),
                                  std::move(rules), std::move(scope), std::move(opts)),
      owner_number);
  // An overlay of a later owner stays in its place, and keeps its own choice.
  if (auto &registered = overlays_[local_id][id]; registered.owner_number == owner_number) {
    registered.attach_member_certificate = attach_member_certificate;
  }
}

void OverlayManager::receive_message(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data) {
  OverlayIdShort overlay_id;
  tl_object_ptr<tos_api::overlay_messageExtra> extra;
  td::Slice parsed_data = data;
  auto R = fetch_tl_prefix<tos_api::overlay_messageWithExtra>(parsed_data, true);
  if (R.is_ok()) {
    overlay_id = OverlayIdShort{R.ok()->overlay_};
    extra = std::move(R.ok()->extra_);
  } else {
    auto R2 = fetch_tl_prefix<tos_api::overlay_message>(parsed_data, true);
    if (R2.is_ok()) {
      overlay_id = OverlayIdShort{R2.ok()->overlay_};
    } else {
      VLOG(OVERLAY_WARNING) << this << ": can not parse overlay message [" << src << "->" << dst
                            << "]: " << R2.move_as_error();
      return;
    }
  }

  auto it = overlays_.find(dst);
  if (it == overlays_.end()) {
    VLOG(OVERLAY_NOTICE) << this << ": message to unknown overlay " << overlay_id << "@" << dst;
    return;
  }
  auto it2 = it->second.find(overlay_id);
  if (it2 == it->second.end()) {
    VLOG(OVERLAY_NOTICE) << this << ": message to localid is not in overlay " << overlay_id << "@" << dst;

    if (buffer_limits_.max_packets != 0 && buffer_limits_.max_data_size >= data.size()) {
      while (buffered_requests_.total_packets >= buffer_limits_.max_packets ||
             buffered_requests_.total_data_size + data.size() > buffer_limits_.max_data_size) {
        buffered_requests_.evict_oldest();
      }

      buffered_requests_.add_request(src, dst, overlay_id, std::move(data), std::nullopt);
    }
    return;
  }

  data.confirm_read(data.size() - parsed_data.size());
  td::actor::send_closure(it2->second.overlay, &Overlay::update_throughput_in_ctr, src, data.size(), false, false);
  td::actor::send_closure(it2->second.overlay, &Overlay::receive_message, src, std::move(extra), std::move(data));
}

void OverlayManager::receive_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                                   td::Promise<td::BufferSlice> promise) {
  receive_query_ex(src, dst, std::move(data), adnl::ignore_answer_metadata(std::move(promise)));
}

// The answer is forwarded whole, delivery metadata included, through the
// buffer as well: its delivery deadline is set once, by whoever answers, and
// nothing on the way restarts it.
void OverlayManager::receive_query_ex(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                                      td::Promise<adnl::AdnlQueryAnswer> promise) {
  OverlayIdShort overlay_id;
  tl_object_ptr<tos_api::overlay_messageExtra> extra;
  td::Slice parsed_data = data;
  auto R = fetch_tl_prefix<tos_api::overlay_queryWithExtra>(parsed_data, true);
  if (R.is_ok()) {
    overlay_id = OverlayIdShort{R.ok()->overlay_};
    extra = std::move(R.ok()->extra_);
  } else {
    auto R2 = fetch_tl_prefix<tos_api::overlay_query>(parsed_data, true);
    if (R2.is_ok()) {
      overlay_id = OverlayIdShort{R2.ok()->overlay_};
    } else {
      VLOG(OVERLAY_WARNING) << this << ": can not parse overlay query [" << src << "->" << dst
                            << "]: " << R2.move_as_error();
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "bad overlay query header"));
      return;
    }
  }

  auto it = overlays_.find(dst);
  if (it == overlays_.end()) {
    VLOG(OVERLAY_NOTICE) << this << ": query to unknown overlay " << overlay_id << "@" << dst << " from " << src;
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, PSTRING() << "bad local_id " << dst));
    return;
  }
  auto it2 = it->second.find(overlay_id);
  if (it2 == it->second.end()) {
    VLOG(OVERLAY_NOTICE) << this << ": query to localid not in overlay " << overlay_id << "@" << dst << " from " << src;

    if (buffer_limits_.max_packets != 0 && buffer_limits_.max_data_size >= data.size()) {
      while (buffered_requests_.total_packets >= buffer_limits_.max_packets ||
             buffered_requests_.total_data_size + data.size() > buffer_limits_.max_data_size) {
        buffered_requests_.evict_oldest();
      }

      buffered_requests_.add_request(src, dst, overlay_id, std::move(data), std::move(promise));
    } else {
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, PSTRING() << "bad overlay_id " << overlay_id));
    }
    return;
  }

  data.confirm_read(data.size() - parsed_data.size());
  td::actor::send_closure(it2->second.overlay, &Overlay::update_throughput_in_ctr, src, data.size(), true, false);
  promise = [overlay = it2->second.overlay.get(), promise = std::move(promise),
             src](td::Result<adnl::AdnlQueryAnswer> R) mutable {
    if (R.is_ok()) {
      td::actor::send_closure(overlay, &Overlay::update_throughput_out_ctr, src, R.ok().data.size(), false, true);
    }
    promise.set_result(std::move(R));
  };
  td::actor::send_closure(it2->second.overlay, &Overlay::receive_query, src, std::move(extra), std::move(data),
                          std::move(promise));
}

void OverlayManager::send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id,
                                std::string name, td::Promise<td::BufferSlice> promise, td::Timestamp timeout,
                                td::BufferSlice query, td::uint64 max_answer_size) {
  CHECK(query.size() <= adnl::Adnl::huge_packet_max_size());

  auto extra = create_tl_object<tos_api::overlay_messageExtra>();
  extra->flags_ = 0;

  auto it = overlays_.find(src);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::update_throughput_out_ctr, dst, query.size(), true, false);
      promise = [overlay = it2->second.overlay.get(), promise = std::move(promise),
                 dst](td::Result<td::BufferSlice> R) mutable {
        if (R.is_ok()) {
          td::actor::send_closure(overlay, &Overlay::update_throughput_in_ctr, dst, R.ok().size(), false, true);
        }
        promise.set_result(std::move(R));
      };
      if (!it2->second.member_certificate.empty()) {
        extra->flags_ |= 1;
        extra->certificate_ = it2->second.member_certificate.tl();
      }
    }
  }

  auto extra_flags = extra->flags_;
  td::BufferSlice serialized_query =
      (extra_flags ? create_serialize_tl_object_suffix<tos_api::overlay_queryWithExtra>(
                         query.as_slice(), overlay_id.tl(), std::move(extra))
                   : create_serialize_tl_object_suffix<tos_api::overlay_query>(query.as_slice(), overlay_id.tl()));

  td::actor::send_closure(quic_, &adnl::AdnlSenderInterface::send_query_ex, src, dst, std::move(name),
                          std::move(promise), timeout, std::move(serialized_query), max_answer_size);
}

void OverlayManager::send_message(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id,
                                  td::BufferSlice object) {
  auto extra = create_tl_object<tos_api::overlay_messageExtra>();
  extra->flags_ = 0;

  auto it = overlays_.find(src);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::update_throughput_out_ctr, dst, object.size(), false,
                              false);
      // Elsewhere the certificate is not sent here, so that messages stay small. Random members get it with a
      // query about every second, and the others hear of it from them.
      const auto &certificate = it2->second.member_certificate;
      if (it2->second.attach_member_certificate && !certificate.empty() && !certificate.is_expired()) {
        extra->flags_ |= 1;
        extra->certificate_ = certificate.tl();
      }
    }
  }

  auto extra_flags = extra->flags_;
  td::BufferSlice serialized_message =
      (extra_flags ? create_serialize_tl_object_suffix<tos_api::overlay_messageWithExtra>(
                         object.as_slice(), overlay_id.tl(), std::move(extra))
                   : create_serialize_tl_object_suffix<tos_api::overlay_message>(object.as_slice(), overlay_id.tl()));

  td::actor::send_closure(quic_, &adnl::AdnlSenderInterface::send_message, src, dst, std::move(serialized_message));
}

void OverlayManager::send_broadcast(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id, td::BufferSlice object) {
  send_broadcast_ex(local_id, overlay_id, local_id.pubkey_hash(), 0, std::move(object));
}

void OverlayManager::send_broadcast_ex(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id, PublicKeyHash send_as,
                                       td::uint32 flags, td::BufferSlice object) {
  CHECK(object.size() <= Overlays::max_simple_broadcast_size());
  broadcasts_out_.account(object.as_slice());
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::send_broadcast, send_as, flags, std::move(object));
    }
  }
}

void OverlayManager::send_broadcast_fec(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                        td::BufferSlice object) {
  send_broadcast_fec_with_extra(local_id, overlay_id, local_id.pubkey_hash(), 0, std::move(object), {});
}

void OverlayManager::send_broadcast_fec_ex(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                           PublicKeyHash send_as, td::uint32 flags, td::BufferSlice object) {
  send_broadcast_fec_with_extra(local_id, overlay_id, send_as, flags, std::move(object), {});
}

void OverlayManager::send_broadcast_fec_with_extra(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                   PublicKeyHash send_as, td::uint32 flags, td::BufferSlice object,
                                                   td::BufferSlice extra) {
  CHECK(object.size() <= Overlays::max_fec_broadcast_size());
  broadcasts_out_.account(object.as_slice());
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::send_broadcast_fec, send_as, flags, std::move(object),
                              std::move(extra));
    }
  }
}

void OverlayManager::send_broadcast_plumtree_fec(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                 PublicKeyHash send_as, td::uint32 flags, td::BufferSlice object) {
  CHECK(object.size() <= Overlays::max_fec_broadcast_size());
  broadcasts_out_.account(object.as_slice());
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::send_broadcast_plumtree_fec, send_as, flags,
                              std::move(object));
    }
  }
}

void OverlayManager::send_broadcast_plumtree(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                             PublicKeyHash send_as, td::uint32 flags, td::Bits256 broadcast_id,
                                             td::BufferSlice object) {
  CHECK(object.size() <= Overlays::max_fec_broadcast_size());
  broadcasts_out_.account(object.as_slice());
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::send_broadcast_plumtree, send_as, flags, broadcast_id,
                              std::move(object));
    }
  }
}

void OverlayManager::get_plumtree_stats_records(
    adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
    td::Promise<std::vector<tl_object_ptr<tos_api::overlay_plumtreeStatsRecord>>> promise) {
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::get_plumtree_stats_records, std::move(promise));
      return;
    }
  }
  promise.set_error(td::Status::Error(ErrorCode::notready, "no such overlay"));
}

void OverlayManager::set_privacy_rules(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                       OverlayPrivacyRules rules, td::uint64 owner_number) {
  if (auto *own = find_overlay_of(local_id, overlay_id, owner_number)) {
    td::actor::send_closure(own->overlay, &Overlay::set_privacy_rules, std::move(rules));
  }
}

void OverlayManager::update_certificate(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id, PublicKeyHash key,
                                        std::shared_ptr<Certificate> cert) {
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::add_certificate, key, std::move(cert));
    }
  }
}

void OverlayManager::update_member_certificate(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                               OverlayMemberCertificate certificate, td::uint64 owner_number) {
  if (auto *own = find_overlay_of(local_id, overlay_id, owner_number)) {
    own->member_certificate = certificate;
    td::actor::send_closure(own->overlay, &Overlay::update_member_certificate, certificate);
  }
}

void OverlayManager::update_root_member_list(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                             std::vector<adnl::AdnlNodeIdShort> nodes,
                                             std::vector<PublicKeyHash> root_public_keys,
                                             OverlayMemberCertificate certificate, OverlayPrivacyRules rules,
                                             td::uint64 owner_number) {
  if (auto *own = find_overlay_of(local_id, overlay_id, owner_number)) {
    own->member_certificate = certificate;
    td::actor::send_closure(own->overlay, &Overlay::update_root_member_list, std::move(nodes),
                            std::move(root_public_keys), std::move(certificate), std::move(rules));
  }
}

void OverlayManager::update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                         std::vector<adnl::AdnlNodeIdShort> add,
                                                         std::vector<adnl::AdnlNodeIdShort> remove,
                                                         td::uint64 owner_number) {
  if (auto *own = find_overlay_of(local_id, overlay_id, owner_number)) {
    td::actor::send_closure(own->overlay, &Overlay::update_semiprivate_authorized_nodes, std::move(add),
                            std::move(remove));
  }
}

void OverlayManager::set_test_plumtree_neighbours(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                  std::vector<adnl::AdnlNodeIdShort> neighbours) {
  auto it = overlays_.find(local_id);
  if (it != overlays_.end()) {
    auto it2 = it->second.find(overlay_id);
    if (it2 != it->second.end()) {
      td::actor::send_closure(it2->second.overlay, &Overlay::set_test_plumtree_neighbours, std::move(neighbours));
    }
  }
}

void OverlayManager::get_overlay_random_peers(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                              td::uint32 max_peers,
                                              td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) {
  auto it = overlays_.find(local_id);
  if (it == overlays_.end()) {
    promise.set_error(td::Status::Error(PSTRING() << "no such local id " << local_id));
    return;
  }
  auto it2 = it->second.find(overlay_id);
  if (it2 == it->second.end()) {
    promise.set_error(td::Status::Error(PSTRING() << "no such overlay " << overlay_id));
    return;
  }
  td::actor::send_closure(it2->second.overlay, &Overlay::get_overlay_random_peers, max_peers, std::move(promise));
}

void OverlayManager::get_overlay_neighbours_count(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                  td::Promise<td::uint32> promise) {
  auto it = overlays_.find(local_id);
  if (it == overlays_.end()) {
    promise.set_error(td::Status::Error(PSTRING() << "no such local id " << local_id));
    return;
  }
  auto it2 = it->second.find(overlay_id);
  if (it2 == it->second.end()) {
    promise.set_error(td::Status::Error(PSTRING() << "no such overlay " << overlay_id));
    return;
  }
  td::actor::send_closure(it2->second.overlay, &Overlay::get_neighbours_count, std::move(promise));
}

td::actor::ActorOwn<Overlays> Overlays::create(std::string db_root, td::actor::ActorId<keyring::Keyring> keyring,
                                               td::actor::ActorId<adnl::Adnl> adnl,
                                               td::actor::ActorId<adnl::AdnlSenderEx> quic,
                                               td::actor::ActorId<dht::Dht> dht,
                                               OverlayManagerBufferLimits buffer_limits) {
  return td::actor::create_actor<OverlayManager>("overlaymanager", db_root, keyring, adnl, quic, dht, buffer_limits);
}

OverlayManager::OverlayManager(std::string db_root, td::actor::ActorId<keyring::Keyring> keyring,
                               td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<adnl::AdnlSenderEx> quic,
                               td::actor::ActorId<dht::Dht> dht, OverlayManagerBufferLimits buffer_limits)
    : buffer_limits_(buffer_limits), db_root_(db_root), keyring_(keyring), adnl_(adnl), quic_(quic), dht_node_(dht) {
}

void OverlayManager::start_up() {
  if (!db_root_.empty()) {
    with_db_ = true;
    std::shared_ptr<td::KeyValue> kv =
        std::make_shared<td::RocksDb>(td::RocksDb::open(PSTRING() << db_root_ << "/overlays").move_as_ok());
    db_ = DbType{std::move(kv)};
  }
}

void OverlayManager::save_to_db(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                std::vector<OverlayNode> nodes) {
  if (!with_db_) {
    return;
  }
  std::vector<tl_object_ptr<tos_api::overlay_node>> nodes_vec;
  for (auto &n : nodes) {
    nodes_vec.push_back(n.tl());
  }
  auto obj = create_tl_object<tos_api::overlay_nodes>(std::move(nodes_vec));

  auto key = create_hash_tl_object<tos_api::overlay_db_key_nodes>(local_id.bits256_value(), overlay_id.bits256_value());
  db_.set(key, create_serialize_tl_object<tos_api::overlay_db_nodes>(std::move(obj)), [](td::Result<td::Unit>) {});
}

void OverlayManager::get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) {
  class Cb : public td::actor::Actor {
   public:
    Cb(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) : promise_(std::move(promise)) {
    }
    void incr_pending() {
      pending_++;
    }
    void decr_pending() {
      if (!--pending_) {
        std::sort(res_.begin(), res_.end(),
                  [](const tl_object_ptr<tos_api::engine_validator_overlayStats> &a,
                     const tl_object_ptr<tos_api::engine_validator_overlayStats> &b) {
                    if (a->scope_ != b->scope_) {
                      return a->scope_ < b->scope_;
                    }
                    if (a->overlay_id_ != b->overlay_id_) {
                      return a->overlay_id_ < b->overlay_id_;
                    }
                    return a->adnl_id_ < b->adnl_id_;
                  });
        promise_.set_result(create_tl_object<tos_api::engine_validator_overlaysStats>(std::move(res_)));
        stop();
      }
    }
    void receive_answer(tl_object_ptr<tos_api::engine_validator_overlayStats> res) {
      if (res) {
        res_.push_back(std::move(res));
      }
      decr_pending();
    }

   private:
    std::vector<tl_object_ptr<tos_api::engine_validator_overlayStats>> res_;
    size_t pending_{1};
    td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise_;
  };

  auto act = td::actor::create_actor<Cb>("overlaysstatsmerger", std::move(promise)).release();

  for (auto &a : overlays_) {
    for (auto &b : a.second) {
      td::actor::send_closure(act, &Cb::incr_pending);
      td::actor::send_closure(b.second.overlay, &Overlay::get_stats,
                              [act](td::Result<tl_object_ptr<tos_api::engine_validator_overlayStats>> R) {
                                if (R.is_ok()) {
                                  td::actor::send_closure(act, &Cb::receive_answer, R.move_as_ok());
                                } else {
                                  td::actor::send_closure(act, &Cb::receive_answer, nullptr);
                                }
                              });
    }
  }

  td::actor::send_closure(act, &Cb::decr_pending);
}

void OverlayManager::forget_peer(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay,
                                 adnl::AdnlNodeIdShort peer_id) {
  auto it = overlays_.find(local_id);
  if (it == overlays_.end()) {
    return;
  }
  auto it2 = it->second.find(overlay);
  if (it2 == it->second.end()) {
    return;
  }
  td::actor::send_closure(it2->second.overlay, &Overlay::forget_peer, peer_id);
}

void OverlayManager::collect(metrics::MetricsPromise promise) {
  connect(std::move(promise), collect_coro());
}

std::optional<metrics::CollectionReservation> OverlayManager::reservation() const {
  std::size_t drains = 0;
  for (const auto &[_, by_overlay] : overlays_) {
    if (by_overlay.size() > metrics::kTrafficDrainLimit - drains)
      return std::nullopt;
    drains += by_overlay.size();
  }
  return metrics::traffic_collection_reservation(
      broadcasts_in_.cells() + broadcasts_out_.cells(), drains,
      std::max(broadcasts_in_.label_capacity(), broadcasts_out_.label_capacity()));
}

void OverlayManager::collect_with_budget(metrics::MetricsPromise promise, metrics::CollectionBudget budget) {
  connect(std::move(promise), collect_coro(budget));
}

td::actor::Task<metrics::MetricSet> OverlayManager::collect_coro(metrics::CollectionBudget budget) {
  std::size_t count = 0;
  if (budget.bounded) {
    for (const auto &[_, by_overlay] : overlays_) {
      if (by_overlay.size() > metrics::kTrafficDrainLimit - count)
        co_return metrics::shed_status("collector_drain_limit");
      count += by_overlay.size();
    }
    const auto declared = metrics::traffic_collection_reservation(
        broadcasts_in_.cells() + broadcasts_out_.cells(), count,
        std::max(broadcasts_in_.label_capacity(), broadcasts_out_.label_capacity()));
    if (!declared || !budget.admits(*declared) || budget.expired())
      co_return metrics::shed_status(metrics::kShedOverBudget);
  }
  std::vector<td::actor::StartedTask<td::Unit>> drains;
  if (budget.bounded)
    drains.reserve(count);
  for (const auto &[_, by_overlay] : overlays_) {
    for (const auto &[__, desc] : by_overlay) {
      drains.push_back(td::actor::ask(desc.overlay.get(), &Overlay::collect_metrics));
    }
  }
  // Child deltas may add named cells while this actor awaits their drains.
  co_await td::actor::all_wrap(std::move(drains));
  co_return metrics::collect_traffic_with_budget(broadcasts_in_, broadcasts_out_, count, budget);
}

void OverlayManager::absorb_broadcasts(metrics::TlTrafficBucket delta, td::Promise<td::Unit> done) {
  broadcasts_in_ += delta;
  done.set_value(td::Unit{});
}

Certificate::Certificate(PublicKey issued_by, td::int32 expire_at, td::uint32 max_size, td::uint32 flags,
                         td::BufferSlice signature)
    : issued_by_(issued_by)
    , expire_at_(expire_at)
    , max_size_(max_size)
    , flags_(flags)
    , signature_(td::SharedSlice(signature.as_slice())) {
}

Certificate::Certificate(PublicKeyHash issued_by, td::int32 expire_at, td::uint32 max_size, td::uint32 flags,
                         td::BufferSlice signature)
    : issued_by_(issued_by)
    , expire_at_(expire_at)
    , max_size_(max_size)
    , flags_(flags)
    , signature_(td::SharedSlice(signature.as_slice())) {
}

void Certificate::set_signature(td::BufferSlice signature) {
  signature_ = td::SharedSlice{signature.as_slice()};
}

void Certificate::set_issuer(PublicKey issuer) {
  issued_by_ = issuer;
}

constexpr td::uint32 cert_default_flags(td::uint32 max_size) {
  return (max_size > Overlays::max_simple_broadcast_size() ? CertificateFlags::AllowFec : 0) |
         CertificateFlags::Trusted;
}

td::BufferSlice Certificate::to_sign(OverlayIdShort overlay_id, PublicKeyHash issued_to) const {
  if (flags_ == cert_default_flags(max_size_)) {
    return create_serialize_tl_object<tos_api::overlay_certificateId>(overlay_id.tl(), issued_to.tl(), expire_at_,
                                                                      max_size_);
  } else {
    return create_serialize_tl_object<tos_api::overlay_certificateIdV2>(overlay_id.tl(), issued_to.tl(), expire_at_,
                                                                        max_size_, flags_);
  }
}

const PublicKeyHash Certificate::issuer_hash() const {
  PublicKeyHash r;
  issued_by_.visit(
      td::overloaded([&](const PublicKeyHash &x) { r = x; }, [&](const PublicKey &x) { r = x.compute_short_id(); }));
  return r;
}
const PublicKey &Certificate::issuer() const {
  return issued_by_.get<PublicKey>();
}

const td::SharedSlice &Certificate::signature() const {
  return signature_;
}

td::Result<std::shared_ptr<Certificate>> Certificate::create(const tl_object_ptr<tos_api::overlay_Certificate> &cert) {
  std::shared_ptr<Certificate> res;
  tos_api::downcast_call(*cert.get(),
                         td::overloaded([&](tos_api::overlay_emptyCertificate &obj) { res = nullptr; },
                                        [&](tos_api::overlay_certificate &obj) {
                                          res = std::make_shared<Certificate>(PublicKey{obj.issued_by_}, obj.expire_at_,
                                                                              static_cast<td::uint32>(obj.max_size_),
                                                                              cert_default_flags(obj.max_size_),
                                                                              std::move(obj.signature_));
                                        },
                                        [&](tos_api::overlay_certificateV2 &obj) {
                                          res = std::make_shared<Certificate>(PublicKey{obj.issued_by_}, obj.expire_at_,
                                                                              static_cast<td::uint32>(obj.max_size_),
                                                                              static_cast<td::uint32>(obj.flags_),
                                                                              std::move(obj.signature_));
                                        }));
  return std::move(res);
}

BroadcastCheckResult Certificate::check(PublicKeyHash node, OverlayIdShort overlay_id, td::int32 unix_time,
                                        td::uint32 size, bool is_fec, bool skip_check_signature) const {
  if (size > max_size_) {
    return BroadcastCheckResult::Forbidden;
  }
  if (unix_time > expire_at_) {
    return BroadcastCheckResult::Forbidden;
  }
  if (is_fec && !(flags_ & CertificateFlags::AllowFec)) {
    return BroadcastCheckResult::Forbidden;
  }

  if (!skip_check_signature) {
    auto R1 = issued_by_.get<PublicKey>().create_encryptor();
    if (R1.is_error()) {
      return BroadcastCheckResult::Forbidden;
    }
    auto E = R1.move_as_ok();
    auto B = to_sign(overlay_id, node);
    TD_PERF_COUNTER(check_signature_overlay_certificate);
    if (E->check_signature(B.as_slice(), signature_.as_slice()).is_error()) {
      return BroadcastCheckResult::Forbidden;
    }
  }

  return (flags_ & CertificateFlags::Trusted) ? BroadcastCheckResult::Allowed : BroadcastCheckResult::NeedCheck;
}

tl_object_ptr<tos_api::overlay_Certificate> Certificate::tl() const {
  if (flags_ == cert_default_flags(max_size_)) {
    return create_tl_object<tos_api::overlay_certificate>(issued_by_.get<PublicKey>().tl(), expire_at_, max_size_,
                                                          signature_.clone_as_buffer_slice());
  }
  return create_tl_object<tos_api::overlay_certificateV2>(issued_by_.get<PublicKey>().tl(), expire_at_, max_size_,
                                                          flags_, signature_.clone_as_buffer_slice());
}

tl_object_ptr<tos_api::overlay_Certificate> Certificate::empty_tl() {
  return create_tl_object<tos_api::overlay_emptyCertificate>();
}

OverlayMemberCertificate::OverlayMemberCertificate(const tos_api::overlay_MemberCertificate *cert) {
  if (!cert) {
    expire_at_ = std::numeric_limits<td::int32>::max();
    return;
  }
  if (cert->get_id() == tos_api::overlay_emptyMemberCertificate::ID) {
    expire_at_ = std::numeric_limits<td::int32>::max();
    return;
  }
  CHECK(cert->get_id() == tos_api::overlay_memberCertificate::ID);
  const auto *real_cert = static_cast<const tos_api::overlay_memberCertificate *>(cert);
  signed_by_ = PublicKey(real_cert->issued_by_);
  flags_ = real_cert->flags_;
  slot_ = real_cert->slot_;
  expire_at_ = real_cert->expire_at_;
  signature_ = td::SharedSlice(real_cert->signature_.as_slice());
}

td::Status OverlayMemberCertificate::check_signature(const adnl::AdnlNodeIdShort &node) {
  if (is_expired()) {
    return td::Status::Error(ErrorCode::notready, "certificate is expired");
  }
  td::BufferSlice data_to_sign = to_sign_data(node);

  TRY_RESULT(encryptor, signed_by_.create_encryptor());
  TRY_STATUS(encryptor->check_signature(data_to_sign.as_slice(), signature_.as_slice()));
  return td::Status::OK();
}

}  // namespace overlay

}  // namespace tos
