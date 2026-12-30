/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    In addition, as a special exception, the copyright holders give permission
    to link the code of portions of this program with the OpenSSL library.
    You must obey the GNU General Public License in all respects for all
    of the code used other than OpenSSL. If you modify file(s) with this
    exception, you may extend this exception to your version of the file(s),
    but you are not obligated to do so. If you do not wish to do so, delete this
    exception statement from your version. If you delete this exception statement
    from all source files in the program, then also delete it here.

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include "keys/keys.hpp"
#include "td/actor/actor.h"
#include "td/utils/SharedSlice.h"
#include "td/utils/Status.h"
#include "td/utils/base64.h"
#include "td/utils/buffer.h"
#include "td/utils/misc.h"
#include "td/utils/port/IPAddress.h"
#include "tos/tos-types.h"

class ValidatorEngineConsole;

class Tokenizer {
 public:
  Tokenizer(td::BufferSlice data);

  void skipspc();
  bool endl();
  td::Status check_endl() {
    if (!endl()) {
      return td::Status::Error("extra data after query");
    } else {
      return td::Status::OK();
    }
  }

  td::Result<td::Slice> get_raw_token();
  td::Result<td::Slice> peek_raw_token();

  template <typename T>
  inline td::Result<T> get_token() {
    TRY_RESULT(S, get_raw_token());
    return td::to_integer_safe<T>(S);
  }
  template <typename T>
  inline td::Result<std::vector<T>> get_token_vector();

 private:
  td::BufferSlice data_;
  td::Slice remaining_;
};

template <>
inline td::Result<td::Slice> Tokenizer::get_token() {
  return get_raw_token();
}

template <>
inline td::Result<std::string> Tokenizer::get_token() {
  TRY_RESULT(S, get_raw_token());
  return S.str();
}

template <>
inline td::Result<td::BufferSlice> Tokenizer::get_token() {
  TRY_RESULT(S, get_raw_token());
  TRY_RESULT(F, td::hex_decode(S));
  return td::BufferSlice{F};
}

template <>
inline td::Result<td::SharedSlice> Tokenizer::get_token() {
  TRY_RESULT(S, get_raw_token());
  TRY_RESULT(F, td::hex_decode(S));
  return td::SharedSlice{F};
}

template <>
inline td::Result<td::Bits256> Tokenizer::get_token() {
  TRY_RESULT(word, get_raw_token());
  std::string data;
  if (word.size() == 64) {
    TRY_RESULT_ASSIGN(data, td::hex_decode(word));
  } else if (word.size() == 44) {
    TRY_RESULT_ASSIGN(data, td::base64_decode(word));
  } else {
    return td::Status::Error("cannot parse keyhash: bad length");
  }
  td::Bits256 v;
  v.as_slice().copy_from(data);
  return v;
}

template <>
inline td::Result<tos::PublicKeyHash> Tokenizer::get_token() {
  TRY_RESULT(x, get_token<td::Bits256>());
  return tos::PublicKeyHash{x};
}

template <>
inline td::Result<td::IPAddress> Tokenizer::get_token() {
  TRY_RESULT(S, get_raw_token());
  td::IPAddress addr;
  TRY_STATUS(addr.init_host_port(S.str()));
  return addr;
}

template <typename T>
inline td::Result<std::vector<T>> Tokenizer::get_token_vector() {
  TRY_RESULT(word, get_token<std::string>());
  if (word != "[") {
    return td::Status::Error("'[' expected");
  }

  std::vector<T> res;
  while (true) {
    TRY_RESULT(w, peek_raw_token());

    if (w == "]") {
      get_raw_token();
      return res;
    }
    TRY_RESULT(val, get_token<T>());
    res.push_back(std::move(val));
  }
}

template <>
inline td::Result<tos::ShardIdFull> Tokenizer::get_token() {
  TRY_RESULT(word, get_raw_token());
  auto r_wc = td::to_integer_safe<tos::WorkchainId>(word);
  if (r_wc.is_ok()) {
    TRY_RESULT_ASSIGN(word, get_raw_token());
    TRY_RESULT(shard, td::to_integer_safe<td::int64>(word));
    return tos::ShardIdFull{r_wc.move_as_ok(), (tos::ShardId)shard};
  }
  return tos::ShardIdFull::parse(word);
}

class QueryRunner {
 public:
  virtual ~QueryRunner() = default;
  virtual std::string name() const = 0;
  virtual std::string help() const = 0;
  virtual td::Status run(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer) const = 0;
};

template <class T>
class QueryRunnerImpl : public QueryRunner {
 public:
  std::string name() const override {
    return T::get_name();
  }
  std::string help() const override {
    return T::get_help();
  }
  td::Status run(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer) const override {
    td::actor::create_actor<T>(PSTRING() << "query " << name(), std::move(console), std::move(tokenizer)).release();
    return td::Status::OK();
  }
  QueryRunnerImpl() {
  }
};

class Query : public td::actor::Actor {
 public:
  virtual ~Query() = default;
  Query(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : console_(console), tokenizer_(std::move(tokenizer)) {
  }
  void start_up() override;
  virtual td::Status run() = 0;
  virtual td::Status send() = 0;
  void receive_wrap(td::BufferSlice R);
  virtual td::Status receive(td::BufferSlice R) = 0;
  auto create_promise() {
    return td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::BufferSlice> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &Query::handle_error, R.move_as_error());
      } else {
        td::actor::send_closure(SelfId, &Query::receive_wrap, R.move_as_ok());
      }
    });
  }
  virtual std::string name() const = 0;
  void handle_error(td::Status error);

  static std::string time_to_human(int unixtime) {
    char time_buffer[80];
    time_t rawtime = unixtime;
    struct tm tInfo;
#if defined(_WIN32) || defined(_WIN64)
    struct tm* timeinfo = localtime_s(&tInfo, &rawtime) ? nullptr : &tInfo;
#else
    struct tm* timeinfo = localtime_r(&rawtime, &tInfo);
#endif
    assert(timeinfo == &tInfo);
    strftime(time_buffer, 80, "%c", timeinfo);
    return std::string(time_buffer);
  }

 protected:
  td::actor::ActorId<ValidatorEngineConsole> console_;
  Tokenizer tokenizer_;
};

class GetTimeQuery : public Query {
 public:
  GetTimeQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "get-time";
  }
  static std::string get_help() {
    return "get-time\tshows current server unixtime";
  }
  std::string name() const override {
    return get_name();
  }

 private:
};

class GetHelpQuery : public Query {
 public:
  GetHelpQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "help";
  }
  static std::string get_help() {
    return "help [command]\tshows help";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string command_;
};

class GetLicenseQuery : public Query {
 public:
  GetLicenseQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "license";
  }
  static std::string get_help() {
    return "license\tshows license info";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string command_;
};

class NewKeyQuery : public Query {
 public:
  NewKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "new-key";
  }
  static std::string get_help() {
    return "new-key\tgenerates new key pair on server";
  }
  std::string name() const override {
    return get_name();
  }

 private:
};

class ImportPrivateKeyFileQuery : public Query {
 public:
  ImportPrivateKeyFileQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "import-f";
  }
  static std::string get_help() {
    return "import-f <filename>\timport private key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class ExportPublicKeyQuery : public Query {
 public:
  ExportPublicKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "export-pub";
  }
  static std::string get_help() {
    return "export-pub <keyhash>\texports public key by key hash";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class ExportPublicKeyFileQuery : public Query {
 public:
  ExportPublicKeyFileQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "export-pubf";
  }
  static std::string get_help() {
    return "export-pub-f <keyhash> <filename>\texports public key by key hash";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
  std::string file_name_;
};

class SignQuery : public Query {
 public:
  SignQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "sign";
  }
  static std::string get_help() {
    return "sign <keyhash> <data>\tsigns bytestring with privkey";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
  td::BufferSlice data_;
};

class SignFileQuery : public Query {
 public:
  SignFileQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "sign-f";
  }
  static std::string get_help() {
    return "sign-f <keyhash> <infile> <outfile>\tsigns bytestring with privkey";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
  std::string in_file_;
  std::string out_file_;
};

class ExportAllPrivateKeysQuery : public Query {
 public:
  ExportAllPrivateKeysQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice R) override;
  static std::string get_name() {
    return "export-all-private-keys";
  }
  static std::string get_help() {
    return "export-all-private-keys <directory>\texports all private keys from validator engine and stores them to "
           "<directory>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string directory_;
  tos::PrivateKey client_pk_;
};

class AddAdnlAddrQuery : public Query {
 public:
  AddAdnlAddrQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-adnl";
  }
  static std::string get_help() {
    return "add-adnl <keyhash> <category>\tuse key as ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
  td::uint32 category_;
};

class AddDhtIdQuery : public Query {
 public:
  AddDhtIdQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-dht";
  }
  static std::string get_help() {
    return "add-dht <keyhash>\tcreate DHT node with specified ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class AddValidatorPermanentKeyQuery : public Query {
 public:
  AddValidatorPermanentKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-perm-key";
  }
  static std::string get_help() {
    return "add-perm-key <keyhash> <election-date> <expire-at>\tadd validator permanent key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
  td::uint32 election_date_;
  td::uint32 expire_at_;
};

class AddValidatorTempKeyQuery : public Query {
 public:
  AddValidatorTempKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-temp-key";
  }
  static std::string get_help() {
    return "add-temp-key <permkeyhash> <keyhash> <expireat>\tadd validator temp key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash perm_key_hash_;
  tos::PublicKeyHash key_hash_;
  td::uint32 expire_at_;
};

class AddValidatorAdnlAddrQuery : public Query {
 public:
  AddValidatorAdnlAddrQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-validator-addr";
  }
  static std::string get_help() {
    return "add-validator-addr <permkeyhash> <keyhash> <expireat>\tadd validator ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash perm_key_hash_;
  tos::PublicKeyHash key_hash_;
  td::uint32 expire_at_;
};

class ChangeFullNodeAdnlAddrQuery : public Query {
 public:
  ChangeFullNodeAdnlAddrQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "change-full-node-addr";
  }
  static std::string get_help() {
    return "change-full-node-addr <keyhash>\tchanges fullnode ADNL address";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class AddLiteServerQuery : public Query {
 public:
  AddLiteServerQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-liteserver";
  }
  static std::string get_help() {
    return "add-liteserver <port> <keyhash>\tadd liteserver";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::uint16 port_;
  tos::PublicKeyHash key_hash_;
};

class DelAdnlAddrQuery : public Query {
 public:
  DelAdnlAddrQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-adnl";
  }
  static std::string get_help() {
    return "del-adnl <keyhash>\tdel unused ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class DelDhtIdQuery : public Query {
 public:
  DelDhtIdQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-dht";
  }
  static std::string get_help() {
    return "del-dht <keyhash>\tdel unused DHT node";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class DelValidatorPermanentKeyQuery : public Query {
 public:
  DelValidatorPermanentKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-perm-key";
  }
  static std::string get_help() {
    return "del-perm-key <keyhash>\tforce del unused validator permanent key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash key_hash_;
};

class DelValidatorTempKeyQuery : public Query {
 public:
  DelValidatorTempKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-temp-key";
  }
  static std::string get_help() {
    return "del-temp-key <permkeyhash> <keyhash>\tforce del unused validator temp key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash perm_key_hash_;
  tos::PublicKeyHash key_hash_;
};

class DelValidatorAdnlAddrQuery : public Query {
 public:
  DelValidatorAdnlAddrQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-validator-addr";
  }
  static std::string get_help() {
    return "del-validator-addr <permkeyhash> <keyhash>\tforce del unused validator ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash perm_key_hash_;
  tos::PublicKeyHash key_hash_;
};

class GetConfigQuery : public Query {
 public:
  GetConfigQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-config";
  }
  static std::string get_help() {
    return "get-config\tdownloads current config";
  }
  std::string name() const override {
    return get_name();
  }

 private:
};

class SetVerbosityQuery : public Query {
 public:
  SetVerbosityQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-verbosity";
  }
  static std::string get_help() {
    return "set-verbosity <value>\tchanges verbosity level";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::uint32 verbosity_;
};

class GetStatsQuery : public Query {
 public:
  GetStatsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-stats";
  }
  static std::string get_help() {
    return "get-stats\tprints stats";
  }
  std::string name() const override {
    return get_name();
  }
};

class QuitQuery : public Query {
 public:
  QuitQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override {
    return tokenizer_.check_endl();
  }
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override {
    UNREACHABLE();
  }
  static std::string get_name() {
    return "quit";
  }
  static std::string get_help() {
    return "quit\tcloses client";
  }
  std::string name() const override {
    return get_name();
  }

 private:
};

class AddNetworkAddressQuery : public Query {
 public:
  AddNetworkAddressQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-addr";
  }
  static std::string get_help() {
    return "add-addr <ip> {cats...} {priocats...}\tadds ip address to address list";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::IPAddress addr_;
  std::vector<td::int32> cats_;
  std::vector<td::int32> prio_cats_;
};

class DelNetworkAddressQuery : public Query {
 public:
  DelNetworkAddressQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-addr";
  }
  static std::string get_help() {
    return "del-addr <ip> {cats...} {priocats...}\tremoves ip address from address list";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::IPAddress addr_;
  std::vector<td::int32> cats_;
  std::vector<td::int32> prio_cats_;
};

class AddNetworkProxyAddressQuery : public Query {
 public:
  AddNetworkProxyAddressQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-proxy-addr";
  }
  static std::string get_help() {
    return "add-proxy-addr <inip> <outip> <id> <secret> {cats...} {priocats...}\tadds ip address to address list";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::IPAddress in_addr_;
  td::IPAddress out_addr_;
  td::Bits256 id_;
  td::BufferSlice shared_secret_;
  std::vector<td::int32> cats_;
  std::vector<td::int32> prio_cats_;
};

class AddQuicAddressQuery : public Query {
 public:
  AddQuicAddressQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-quic-addr";
  }
  static std::string get_help() {
    return "add-quic-addr <ip> {cats...} {priocats...}\tadds quic ip address to address list";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::IPAddress addr_;
  std::vector<td::int32> cats_;
  std::vector<td::int32> prio_cats_;
};

class DelQuicAddressQuery : public Query {
 public:
  DelQuicAddressQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-quic-addr";
  }
  static std::string get_help() {
    return "del-quic-addr <ip> {cats...} {priocats...}\tremoves quic ip address from address list";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::IPAddress addr_;
  std::vector<td::int32> cats_;
  std::vector<td::int32> prio_cats_;
};

/// This validator's permission to stand in one election, with one account's money.
///
/// It replaced `create-election-bid`, which built an Ed25519 stake transaction the
/// elector does not accept. A stake is placed by a controller account, authorised by a
/// root key this host never holds; what this node can give is the signature the elector
/// will check, over the exact terms it was asked to agree to.
class CreatePqStakeAuthorizationQuery : public Query {
 public:
  CreatePqStakeAuthorizationQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "create-stake-authorization";
  }
  static std::string get_help() {
    return "create-stake-authorization <election-date> <max-factor> <adnl-addr> <src-addr> "
           "<fname>\tsign this validator's stake for the account that sends it, which must be "
           "the node's validator id";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::uint32 date_;
  td::uint32 max_factor_;
  tos::Bits256 adnl_addr_;
  tos::Bits256 src_addr_;
  std::string fname_;
};

/// The same permission, asserting which consensus key signs it: refused unless that is the
/// key the node's schedule assigns to the election (see consensus-key-schedule.h).
class CreatePqStakeAuthorizationWithKeyQuery : public Query {
 public:
  CreatePqStakeAuthorizationWithKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "create-stake-authorization-with-key";
  }
  static std::string get_help() {
    return "create-stake-authorization-with-key <election-date> <max-factor> <adnl-addr> <src-addr> <key-id> "
           "<fname>\tas create-stake-authorization, refused unless <key-id> is the key the schedule assigns to the "
           "election";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::uint32 date_;
  td::uint32 max_factor_;
  tos::Bits256 adnl_addr_;
  tos::Bits256 src_addr_;
  tos::Bits256 key_id_;
  std::string fname_;
};

/// The post-quantum consensus keys the node holds: identities, windows, files. Never seeds.
class GetPqConsensusKeysQuery : public Query {
 public:
  GetPqConsensusKeysQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-pq-consensus-keys";
  }
  static std::string get_help() {
    return "get-pq-consensus-keys\tlist the post-quantum consensus keys this node holds";
  }
  std::string name() const override {
    return get_name();
  }
};

/// What the validator registry says about the validators and about this node. Changes nothing.
class ShowRegistryQuery : public Query {
 public:
  ShowRegistryQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "show-registry";
  }
  static std::string get_help() {
    return "show-registry\tshow the registered validators and relays as this node reads them, and its own address";
  }
  std::string name() const override {
    return get_name();
  }
};

/// Whether the node has left the public network, and what keeps it there. Changes nothing.
class IsolationStatusQuery : public Query {
 public:
  IsolationStatusQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "isolation-status";
  }
  static std::string get_help() {
    return "isolation-status\tshow whether this node has left the public network and every condition that is not met";
  }
  std::string name() const override {
    return get_name();
  }
};

/// Turns isolation off at once, or allows it again. Both hold after a restart.
class SetIsolationQuery : public Query {
 public:
  SetIsolationQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-isolation";
  }
  static std::string get_help() {
    return "set-isolation off|auto\toff: return to the public network and stay there; auto: leave it once every "
           "condition is met";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  bool allowed_ = false;
};

/// Hold one more consensus key while running, for a rotation without downtime.
class AddPqConsensusKeyQuery : public Query {
 public:
  AddPqConsensusKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-pq-consensus-key";
  }
  static std::string get_help() {
    return "add-pq-consensus-key <key-file> <valid-from> <expire-at>\thold another post-quantum consensus key: "
           "it signs stakes for elections from <valid-from> (unix time) and stops being used at <expire-at> "
           "(0: never)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_;
  td::uint32 valid_from_;
  td::uint32 expire_at_;
};

/// Stop holding a consensus key: refused for the last key, and for an unexpired key a
/// current, previous or next validator set still lists.
class DelPqConsensusKeyQuery : public Query {
 public:
  DelPqConsensusKeyQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-pq-consensus-key";
  }
  static std::string get_help() {
    return "del-pq-consensus-key <key-id>\tstop holding a post-quantum consensus key no validator set needs";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::Bits256 key_id_;
};

class CreateProposalVoteQuery : public Query {
 public:
  CreateProposalVoteQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "create-proposal-vote";
  }
  static std::string get_help() {
    return "create-proposal-vote <data> <fname>\tcreate proposal vote";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string data_;
  std::string fname_;
};

class CreateComplaintVoteQuery : public Query {
 public:
  CreateComplaintVoteQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "create-complaint-vote";
  }
  static std::string get_help() {
    return "create-complaint-vote <election-id> <data> <fname>\tcreate proposal vote";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::uint32 election_id_;
  std::string data_;
  std::string fname_;
};

class CheckDhtServersQuery : public Query {
 public:
  CheckDhtServersQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "check-dht";
  }
  static std::string get_help() {
    return "check-dht <adnlid>\tchecks, which root DHT servers are accessible from this ADNL addr";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash id_;
};

class GetOverlaysStatsQuery : public Query {
 public:
  GetOverlaysStatsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-overlays-stats";
  }
  static std::string get_help() {
    return "get-overlays-stats\tgets stats for all overlays";
  }
  std::string name() const override {
    return get_name();
  }
};

class GetOverlaysStatsJsonQuery : public Query {
 public:
  GetOverlaysStatsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-overlays-stats-json";
  }
  static std::string get_help() {
    return "get-overlays-stats-json <outfile>\tgets stats for all overlays and writes to json file";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class SignCertificateQuery : public Query {
 public:
  SignCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "sign-cert";
  }
  static std::string get_help() {
    return "sign-cert <overlayid> <adnlid> <expireat> <maxsize> <signwith> <outfile>\tsign overlay certificate by "
           "<signwith> key";
  }
  std::string name() const override {
    return get_name();
  }
  void receive_pubkey(td::BufferSlice R);
  void receive_signature(td::BufferSlice R);

 private:
  void save_certificate();

  td::Bits256 overlay_;
  td::Bits256 id_;
  td::int32 expire_at_;
  td::uint32 max_size_;
  std::string out_file_;
  tos::PublicKeyHash signer_;
  td::BufferSlice signature_;
  std::unique_ptr<tos::tos_api::PublicKey> pubkey_;
  bool has_signature_{0};
  bool has_pubkey_{0};
};

class ImportCertificateQuery : public Query {
 public:
  ImportCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "import-cert";
  }
  static std::string get_help() {
    return "import-cert <overlayid> <adnlid> <key> <certfile>\timport overlay certificate for specific key";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::Bits256 overlay_;
  td::Bits256 id_;
  tos::PublicKeyHash kh_;
  std::string in_file_;
};

class SignShardOverlayCertificateQuery : public Query {
 public:
  SignShardOverlayCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "sign-shard-overlay-cert";
  }
  static std::string get_help() {
    return "sign-shard-overlay-cert <wc>:<shard> <key> <expireat> <maxsize> <outfile>\tsign certificate "
           "for <key> in currently active shard overlay";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::ShardIdFull shard_;
  td::int32 expire_at_;
  tos::PublicKeyHash key_;
  td::uint32 max_size_;
  std::string out_file_;
};

class ImportShardOverlayCertificateQuery : public Query {
 public:
  ImportShardOverlayCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "import-shard-overlay-cert";
  }
  static std::string get_help() {
    return "import-shard-overlay-cert <wc>:<shard> <key> <certfile>\timport certificate for <key> in "
           "currently active shard overlay";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::ShardIdFull shard_;
  tos::PublicKeyHash key_;
  std::string in_file_;
};

class GetActorStatsQuery : public Query {
 public:
  GetActorStatsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-actor-stats";
  }
  static std::string get_help() {
    return "get-actor-stats [<outfile>]\tget actor stats and print it either in stdout or in <outfile>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class GetPerfTimerStatsJsonQuery : public Query {
 public:
  GetPerfTimerStatsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-perf-timer-stats-json";
  }
  static std::string get_help() {
    return "get-perf-timer-stats-json <outfile>\tgets min, average and max event processing time for last 60, 300 and "
           "3600 seconds and writes to json file";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class GetShardOutQueueSizeQuery : public Query {
 public:
  GetShardOutQueueSizeQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-shard-out-queue-size";
  }
  static std::string get_help() {
    return "get-shard-out-queue-size <wc>:<shard> <seqno> [<dest_wc>:<dest_shard>]\treturns number of messages in the "
           "queue of the given shard. Destination shard is optional.";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::BlockId block_id_;
  tos::ShardIdFull dest_ = tos::ShardIdFull{tos::workchainInvalid};
};

class SetExtMessagesBroadcastDisabledQuery : public Query {
 public:
  SetExtMessagesBroadcastDisabledQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-ext-messages-broadcast-disabled";
  }
  static std::string get_help() {
    return "set-ext-messages-broadcast-disabled <value>\tdisable broadcasting and rebroadcasting ext messages; value "
           "is 0 or 1.";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  bool value;
};

class AddCustomOverlayQuery : public Query {
 public:
  AddCustomOverlayQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-custom-overlay";
  }
  static std::string get_help() {
    return "add-custom-overlay <filename>\tadd custom overlay with config from file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class DelCustomOverlayQuery : public Query {
 public:
  DelCustomOverlayQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-custom-overlay";
  }
  static std::string get_help() {
    return "del-custom-overlay <name>\tdelete custom overlay with name <name>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string name_;
};

class ShowCustomOverlaysQuery : public Query {
 public:
  ShowCustomOverlaysQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "show-custom-overlays";
  }
  static std::string get_help() {
    return "show-custom-overlays\tshow all custom overlays";
  }
  std::string name() const override {
    return get_name();
  }
};

class SetStateSerializerEnabledQuery : public Query {
 public:
  SetStateSerializerEnabledQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-state-serializer-enabled";
  }
  static std::string get_help() {
    return "set-state-serializer-enabled <value>\tdisable or enable persistent state serializer; value is 0 or 1";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  bool enabled_;
};

class SetCollatorOptionsJsonQuery : public Query {
 public:
  SetCollatorOptionsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-collator-options-json";
  }
  static std::string get_help() {
    return "set-collator-options-json <filename>\tset collator options from file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class ResetCollatorOptionsQuery : public Query {
 public:
  ResetCollatorOptionsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "reset-collator-options";
  }
  static std::string get_help() {
    return "reset-collator-options\tset collator options to default values";
  }
  std::string name() const override {
    return get_name();
  }
};

class GetCollatorOptionsJsonQuery : public Query {
 public:
  GetCollatorOptionsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-collator-options-json";
  }
  static std::string get_help() {
    return "get-collator-options-json <filename>\tsave current collator options to file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class GetAdnlStatsJsonQuery : public Query {
 public:
  GetAdnlStatsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-adnl-stats-json";
  }
  static std::string get_help() {
    return "get-adnl-stats-json <filename> [all]\tsave adnl stats to <filename>. all - returns all peers (default - "
           "only peers with traffic in the last 10 minutes)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
  bool all_ = false;
};

class GetAdnlStatsQuery : public Query {
 public:
  GetAdnlStatsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-adnl-stats";
  }
  static std::string get_help() {
    return "get-adnl-stats [all]\tdisplay adnl stats. all - returns all peers (default - only peers with traffic in "
           "the last 10 minutes)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
  bool all_ = false;
};

class AddShardQuery : public Query {
 public:
  AddShardQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-shard";
  }
  static std::string get_help() {
    return "add-shard <wc>:<shard>\tstart monitoring shard";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::ShardIdFull shard_;
};

class DelShardQuery : public Query {
 public:
  DelShardQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-shard";
  }
  static std::string get_help() {
    return "del-shard <wc>:<shard>\tstop monitoring shard";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::ShardIdFull shard_;
};

class AddCollatorQuery : public Query {
 public:
  AddCollatorQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-collator";
  }
  static std::string get_help() {
    return "add-collator <adnl_id> <workchain> <shard>\tadd collator with given adnl_id and shard";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash adnl_id_;
  tos::ShardIdFull shard_;
};

class DelCollatorQuery : public Query {
 public:
  DelCollatorQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-collator";
  }
  static std::string get_help() {
    return "del-collator <adnl_id> <workchain> <shard>\tremove collator with given adnl_id and shard";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash adnl_id_;
  tos::ShardIdFull shard_;
};

class CollatorNodeAddWhitelistedValidatorQuery : public Query {
 public:
  CollatorNodeAddWhitelistedValidatorQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "collator-whitelist-add";
  }
  static std::string get_help() {
    return "collator-whitelist-add <adnl_id>\tadd validator adnl id to collator node whitelist";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash adnl_id_;
};

class CollatorNodeDelWhitelistedValidatorQuery : public Query {
 public:
  CollatorNodeDelWhitelistedValidatorQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "collator-whitelist-del";
  }
  static std::string get_help() {
    return "collator-whitelist-del <adnl_id>\tremove validator adnl id from collator node whitelist";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  tos::PublicKeyHash adnl_id_;
};

class CollatorNodeEnableWhitelistQuery : public Query {
 public:
  CollatorNodeEnableWhitelistQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "collator-whitelist-enable";
  }
  static std::string get_help() {
    return "collator-whitelist-enable <value>\tenable or disable collator node whiltelist (value is 0 or 1)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  bool enabled_;
};

class CollatorNodeShowWhitelistQuery : public Query {
 public:
  CollatorNodeShowWhitelistQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "collator-whitelist-show";
  }
  static std::string get_help() {
    return "collator-whitelist-show\tshow collator node whitelist";
  }
  std::string name() const override {
    return get_name();
  }
};

class SetCollatorsListQuery : public Query {
 public:
  SetCollatorsListQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-collators-list";
  }
  static std::string get_help() {
    return "set-collators-list <filename>\tset list of collators from file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class ClearCollatorsListQuery : public Query {
 public:
  ClearCollatorsListQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "clear-collators-list";
  }
  static std::string get_help() {
    return "clear-collators-list\tclear list of collators";
  }
  std::string name() const override {
    return get_name();
  }
};

class ShowCollatorsListQuery : public Query {
 public:
  ShowCollatorsListQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "show-collators-list";
  }
  static std::string get_help() {
    return "show-collators-list\tshow list of collators";
  }
  std::string name() const override {
    return get_name();
  }
};

class GetCollationManagerStatsQuery : public Query {
 public:
  GetCollationManagerStatsQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "collation-manager-stats";
  }
  static std::string get_help() {
    return "collation-manager-stats\tshow stats of collation manager";
  }
  std::string name() const override {
    return get_name();
  }
};

class SignOverlayMemberCertificateQuery : public Query {
 public:
  SignOverlayMemberCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "sign-overlay-member-certificate";
  }
  static std::string get_help() {
    return "sign-overlay-member-certificate <key_hash> <adnl_id> <slot> <expire_at> <filename>\tsign overlay member "
           "certificate for <adnl_id> (hex) with <key_hash> (hex) in slot <slot>, valid until <expire_at>, "
           "save to <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::Bits256 key_hash_;
  td::Bits256 adnl_id_;
  int slot_;
  tos::UnixTime expire_at_;
  std::string file_name_;
};

class ImportFastSyncMemberCertificateQuery : public Query {
 public:
  ImportFastSyncMemberCertificateQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "import-fast-sync-member-certificate";
  }
  static std::string get_help() {
    return "import-fast-sync-membe-rcertificate <adnl_id> <filename>\timport member certificate for fast sync overlay "
           "for <adnl_id> (hex) from <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::Bits256 adnl_id_;
  std::string file_name_;
};

class AddFastSyncOverlayClientQuery : public Query {
 public:
  AddFastSyncOverlayClientQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "add-fast-sync-overlay-client";
  }
  static std::string get_help() {
    return "add-fast-sync-overlay-client <adnl_id> <slot>\tstarts issuing member certificates to <adnl_id> (hex) on "
           "slot (int)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::Bits256 adnl_id_;
  td::int32 slot_;
};

class DelFastSyncOverlayClientQuery : public Query {
 public:
  DelFastSyncOverlayClientQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "del-fast-sync-overlay-client";
  }
  static std::string get_help() {
    return "del-fast-sync-overlay-client <adnl_id> <slot>\tstops issuing member certificates to <adnl_id> (hex)";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  td::Bits256 adnl_id_;
};

class SetShardBlockVerifierConfigQuery : public Query {
 public:
  SetShardBlockVerifierConfigQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-shard-block-verifier-config";
  }
  static std::string get_help() {
    return "set-shard-block-verifier-config <filename>\tset config for shard block verifier from file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class ClearShardBlockVerifierConfigQuery : public Query {
 public:
  ClearShardBlockVerifierConfigQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "clear-shard-block-verifier-config";
  }
  static std::string get_help() {
    return "clear-shard-block-verifier-config <filename>\treset config for shard block verifier";
  }
  std::string name() const override {
    return get_name();
  }
};

class ShowShardBlockVerifierConfigQuery : public Query {
 public:
  ShowShardBlockVerifierConfigQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "show-shard-block-verifier-config";
  }
  static std::string get_help() {
    return "show-shard-block-verifier-config\tshow config of shard block verifier";
  }
  std::string name() const override {
    return get_name();
  }
};

class SetConsensusNoncriticalParamsOverridesQuery : public Query {
 public:
  SetConsensusNoncriticalParamsOverridesQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-consensus-noncritical-params-overrides";
  }
  static std::string get_help() {
    return "set-consensus-noncritical-params-overrides <filename>\tset noncritical params overrides from file";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};

class GetConsensusNoncriticalParamsOverridesQuery : public Query {
 public:
  GetConsensusNoncriticalParamsOverridesQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "get-consensus-noncritical-params-overrides";
  }
  static std::string get_help() {
    return "get-consensus-noncritical-params-overrides\tshow current noncritical params overrides";
  }
  std::string name() const override {
    return get_name();
  }
};

class SetExtMessagePoolOptionsJsonQuery : public Query {
 public:
  SetExtMessagePoolOptionsJsonQuery(td::actor::ActorId<ValidatorEngineConsole> console, Tokenizer tokenizer)
      : Query(console, std::move(tokenizer)) {
  }
  td::Status run() override;
  td::Status send() override;
  td::Status receive(td::BufferSlice data) override;
  static std::string get_name() {
    return "set-ext-message-pool-options-json";
  }
  static std::string get_help() {
    return "set-ext-message-pool-options-json <filename>\tset options for mempool from file <filename>";
  }
  std::string name() const override {
    return get_name();
  }

 private:
  std::string file_name_;
};
