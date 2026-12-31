#add_subdirectory(dummy0)
add_subdirectory(impl)

set(VALIDATOR_DB_SOURCE
  db/archiver.cpp
  db/archiver.hpp
  db/archive-manager.cpp
  db/archive-manager.hpp
  db/archive-slice.cpp
  db/archive-slice.hpp
  db/celldb.cpp
  db/celldb.hpp
  db/permanent-celldb/permanent-celldb-utils.cpp
  db/permanent-celldb/permanent-celldb-utils.h
  db/files-async.hpp
  db/fileref.hpp
  db/fileref.cpp
  db/rootdb.cpp
  db/rootdb.hpp
  db/statedb.hpp
  db/statedb.cpp
  db/staticfilesdb.cpp
  db/staticfilesdb.hpp
  db/db-utils.cpp
  db/db-utils.h
  db/db-event-publisher.cpp
  db/db-event-publisher.hpp

  db/package.hpp
  db/package.cpp
)

set(VALIDATOR_HEADERS
  types.h
  block-handle.hpp
  get-next-key-blocks.h

  downloaders/download-state.hpp
  downloaders/wait-block-data-disk.hpp
  downloaders/wait-block-data.hpp
  downloaders/wait-block-state-merge.hpp
  downloaders/wait-block-state.hpp

  fabric.h
  interfaces/db.h
  interfaces/external-message.h
  interfaces/liteserver.h
  interfaces/out-msg-queue-proof.h
  interfaces/proof.h
  interfaces/shard.h
  interfaces/validator-full-id.h
  interfaces/validator-manager.h
  invariants.hpp

  import-db-slice.hpp
  import-db-slice-local.hpp
  queue-size-counter.hpp
  validator-telemetry.hpp
  weak-ptr-registry.hpp
  storage-stat-cache.hpp
  shard-block-verifier.hpp
  shard-block-retainer.hpp

  collation-manager.hpp
  collator-node/collator-node.hpp
  collator-node/collator-node-session.hpp
  collator-node/utils.hpp
  manager-disk.h
  manager-disk.hpp
  key-block-discovery.h
  manager-init.h
  manager-init.hpp
  manager.h
  manager.hpp
  shard-client.hpp
  state-download-buffer.h
  validate-broadcast.hpp
  validator-group.hpp
  validator-options.hpp
  validator.h
)
set(VALIDATOR_SOURCE
  collation-manager.cpp
  collator-node/collator-node.cpp
  collator-node/collator-node-session.cpp
  collator-node/utils.cpp
  downloaders/wait-block-data.cpp
  get-next-key-blocks.cpp
  import-db-slice.cpp
  import-db-slice-local.cpp
  state-serializer.cpp
  token-manager.cpp
  validate-broadcast.cpp
  validator-telemetry.cpp
  storage-stat-cache.cpp
  shard-block-verifier.cpp
  shard-block-retainer.cpp
  impl/applied-ext-message-cleanup.cpp

  manager.cpp

  consensus/simplex/bus.cpp
  consensus/simplex/candidate-resolver.cpp
  consensus/simplex/certificate.cpp
  consensus/simplex/collator-schedule.cpp
  consensus/simplex/consensus.cpp
  consensus/simplex/db.cpp
  consensus/simplex/metric-collector.cpp
  consensus/simplex/pool.cpp
  consensus/simplex/state-resolver.cpp
  consensus/simplex/stats.cpp
  consensus/simplex/votes.cpp
  consensus/block-accepter.cpp
  consensus/candidate-codec.cpp
  consensus/candidate-codec.h
  consensus/block-producer.cpp
  consensus/block-sync-overlay.cpp
  consensus/block-validator.cpp
  consensus/bridge.cpp
  consensus/bus.cpp
  consensus/chain-state.cpp
  consensus/misbehavior-reporter.cpp
  consensus/payload.cpp
  consensus/private-overlay.cpp
  consensus/session-compat.cpp
  consensus/session-compat.h
  consensus/trace-collector.cpp
  consensus/stats.cpp
  consensus/types.cpp
  consensus/utils.cpp

  ${VALIDATOR_HEADERS}
)

set(DISK_VALIDATOR_SOURCE
  downloaders/wait-block-data-disk.cpp
  manager-disk.cpp
)

set(HARDFORK_VALIDATOR_SOURCE
  downloaders/wait-block-data-disk.cpp
  manager-hardfork.cpp
)

set(FULL_NODE_SOURCE
  validator-transport-authority.h
  full-node.h
  full-node.hpp
  full-node.cpp
  download-route.h
  download-route.cpp
  full-node-query-handler.h
  full-node-query-handler.cpp
  full-node-shard.h
  full-node-shard-admission.h
  full-node-shard.hpp
  full-node-shard.cpp
  full-node-master.h
  full-node-master.hpp
  full-node-master.cpp
  full-node-custom-overlays.hpp
  full-node-custom-overlays.cpp
  full-node-serializer.hpp
  full-node-serializer.cpp
  full-node-fast-sync-overlays.hpp
  full-node-fast-sync-overlays.cpp

  net/download-block-new.hpp
  net/download-block-new.cpp
  net/download-next-blocks.hpp
  net/download-next-blocks.cpp
  net/download-archive-slice.hpp
  net/download-archive-slice.cpp
  net/download-state.hpp
  net/download-state.cpp
  net/download-proof.hpp
  net/download-proof.cpp
  net/get-next-key-blocks.hpp
  net/get-next-key-blocks.cpp
  net/startup-probe.hpp
  net/startup-probe.cpp
)

add_library(validator-measurement STATIC
  measurement/measurement-contract.cpp
  measurement/measurement-contract.h
)
target_include_directories(validator-measurement PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
)
target_link_libraries(validator-measurement PUBLIC tdutils)

# Persistent-state download/processing budget primitives. Lives in its own
# static library so the budget destructor / reservation API live in exactly
# ONE translation unit; both validator-common (where downloaders/ link) and
# full-node (where the actor implementation links) PUBLIC link this so they
# pick up the same set of symbols regardless of link order.
add_library(validator-state-download-budget STATIC
  state-download-buffer.cpp
  state-download-buffer.h
)
target_include_directories(validator-state-download-budget PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
)
target_link_libraries(validator-state-download-budget PUBLIC tdutils tos_crypto)

# The node build record: its encoding, acceptance rules and bounded cache. A
# library of its own, free of overlay and actor code, so the rules can be
# tested alone and a read interface can use them without the validator.
add_library(validator-nodeinfo STATIC
  nodeinfo/build-record.cpp
  nodeinfo/build-record.h
)
target_include_directories(validator-nodeinfo PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
)
target_link_libraries(validator-nodeinfo PUBLIC tdutils tl_api tos_crypto_core)

# The seats of a validator set, read with the node's own notions of a
# validator's identity and of its transport identity.
add_library(validator-nodeinfo-members STATIC
  nodeinfo/build-record-members.cpp
  nodeinfo/build-record-members.h
)
target_link_libraries(validator-nodeinfo-members PUBLIC validator-nodeinfo tos_block)

# From one delivery of the overlay's simple-broadcast entry to the cache, and
# the counts of what was received.
add_library(validator-nodeinfo-receiver STATIC
  nodeinfo/build-record-receiver.cpp
  nodeinfo/build-record-receiver.h
)
target_link_libraries(validator-nodeinfo-receiver PUBLIC validator-nodeinfo-members keys metrics-core)

# A reading of the cache as the lite-server query carries it, for the node
# that answers and for the read interface that asks.
add_library(validator-nodeinfo-lite STATIC
  nodeinfo/build-record-lite.cpp
  nodeinfo/build-record-lite.h
)
target_link_libraries(validator-nodeinfo-lite PUBLIC validator-nodeinfo tl_lite_api tl-lite-utils)

# The validator registry as one masterchain state shows it, and the actor that reads
# it from every applied state. It needs no manager, so its rules can be tested alone.
add_library(validator-registry STATIC
  latest-only.h
  registry-snapshot.cpp
  registry-snapshot.h
  registry-status.cpp
  registry-status.h
  registry-watcher.cpp
  registry-watcher.hpp
)
target_include_directories(validator-registry PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
)
target_link_libraries(validator-registry PUBLIC adnl tos_block keys tl_api metrics-core tdactor tdutils)

# When a validator leaves the public network and when it returns. It decides only and has no actor.
add_library(validator-isolation-policy STATIC
  isolation-policy.cpp
  isolation-policy.h
)
target_link_libraries(validator-isolation-policy PUBLIC validator-registry adnl quic)

# Which seats this node reports its build for, and when: the eligibility of
# the node's own seats and the schedule of its records. No actor, no clock.
add_library(validator-nodeinfo-sender STATIC
  nodeinfo/build-record-sender.cpp
  nodeinfo/build-record-sender.h
)
target_link_libraries(validator-nodeinfo-sender PUBLIC validator-nodeinfo-receiver)

add_library(validator-db OBJECT ${VALIDATOR_DB_SOURCE})
target_include_directories(validator-db PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>)
target_link_libraries(validator-db PUBLIC tdactor adnl tl_api dht tdfec overlay tos_db
                      validator-state-download-budget)

add_library(validator-common OBJECT
  downloaders/download-state.cpp
  downloaders/wait-block-state-merge.cpp
  downloaders/wait-block-state.cpp
  apply-block.cpp
  block-handle.cpp
  manager-init.cpp
  queue-size-counter.cpp
  shard-client.cpp
  validator-full-id.cpp
  validator-options.cpp
  admission-work-profile.cpp
)
target_link_libraries(validator-common PUBLIC validator-db validator-state-download-budget)

add_library(validator STATIC ${VALIDATOR_SOURCE})

# Test builds only: deterministic archive download faults for import benchmarks.
option(TOS_ARCHIVE_IMPORT_FAULT_INJECTION "Inject archive import faults (test builds only)" OFF)
if (TOS_ARCHIVE_IMPORT_FAULT_INJECTION)
  message(WARNING "TOS_ARCHIVE_IMPORT_FAULT_INJECTION: this build is for tests only and must not be released")
  set_source_files_properties(import-db-slice.cpp PROPERTIES COMPILE_DEFINITIONS TOS_ARCHIVE_IMPORT_FAULT_INJECTION)
endif()
# Test builds only: downloads find no public overlay while a file named by the test exists.
option(TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION "Let a test take the public overlays away from downloads (test builds only)" OFF)
if (TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION)
  message(WARNING "TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION: this build is for tests only and must not be released")
  set_source_files_properties(full-node.cpp PROPERTIES COMPILE_DEFINITIONS TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION)
endif()
# Test builds only: while a file named by the test exists, only the members it lists count as sources.
option(TOS_INTERNAL_SOURCE_FAULT_INJECTION "Let a test silence the internal download sources (test builds only)" OFF)
if (TOS_INTERNAL_SOURCE_FAULT_INJECTION)
  message(WARNING "TOS_INTERNAL_SOURCE_FAULT_INJECTION: this build is for tests only and must not be released")
  set_property(SOURCE full-node-fast-sync-overlays.cpp APPEND PROPERTY
               COMPILE_DEFINITIONS TOS_INTERNAL_SOURCE_FAULT_INJECTION)
endif()
# Test builds only: beside each internal overlay runs a client that asks one member for archives.
option(TOS_ARCHIVE_LOAD_CLIENT "Let a test ask one validator for archives at a given rate (test builds only)" OFF)
if (TOS_ARCHIVE_LOAD_CLIENT)
  message(WARNING "TOS_ARCHIVE_LOAD_CLIENT: this build is for tests only and must not be released")
  list(APPEND FULL_NODE_SOURCE test-archive-load.cpp)
  set_property(SOURCE full-node-fast-sync-overlays.cpp APPEND PROPERTY
               COMPILE_DEFINITIONS TOS_ARCHIVE_LOAD_CLIENT)
endif()
# Test builds only: while a file named by the test exists, one member gets no data or bad data from this node.
option(TOS_INTERNAL_ANSWER_FAULT_INJECTION "Let a test spoil the answers to one member (test builds only)" OFF)
if (TOS_INTERNAL_ANSWER_FAULT_INJECTION)
  message(WARNING "TOS_INTERNAL_ANSWER_FAULT_INJECTION: this build is for tests only and must not be released")
  list(APPEND FULL_NODE_SOURCE test-internal-answers.cpp)
  # Which of its downloads the node applied. Noted in the downloads and where blocks are stored.
  add_library(validator-test-downloads STATIC test-downloads.cpp)
  target_include_directories(validator-test-downloads PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
  target_link_libraries(validator-test-downloads PUBLIC tdutils tos_crypto)
  # The download actors have a member more with it, so whoever includes them needs it as well.
  target_compile_definitions(validator-test-downloads PUBLIC TOS_INTERNAL_ANSWER_FAULT_INJECTION)
  target_link_libraries(validator-common PUBLIC validator-test-downloads)
endif()
# Test builds only: a test can shorten the long waits of the isolation, and the life of an address in the DHT.
option(TOS_SHORT_WAITS "Let a test shorten waits of the node (test builds only)" OFF)
if (TOS_SHORT_WAITS)
  message(WARNING "TOS_SHORT_WAITS: this build is for tests only and must not be released")
  add_library(node-test-waits STATIC test-waits.cpp)
  target_include_directories(node-test-waits PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
  target_link_libraries(node-test-waits PUBLIC tdutils)
  # The code that reads the waits is compiled in whatever is linked with this.
  target_compile_definitions(node-test-waits PUBLIC TOS_SHORT_WAITS)
  target_link_libraries(adnl PUBLIC node-test-waits)
endif()
add_library(validator-disk STATIC ${DISK_VALIDATOR_SOURCE})
add_library(validator-hardfork STATIC ${HARDFORK_VALIDATOR_SOURCE})
add_library(full-node STATIC ${FULL_NODE_SOURCE})

if (MSVC)
  # Work around MSVC ICE in consensus/simplex/consensus.cpp by disabling optimizer passes for this TU.
  # Newer MSVC (17.11 / 19.41+) ICEs with the old workaround, so only apply it to older toolsets.
  if (MSVC_VERSION LESS 1941)
    include(CheckCXXCompilerFlag)
    check_cxx_compiler_flag("/d2ssaoptimizer-" TOS_MSVC_HAS_D2SSAOPT)
    set(TOS_MSVC_CONSENSUS_OPTS "/Od" "/GL-")
    if (TOS_MSVC_HAS_D2SSAOPT)
      list(APPEND TOS_MSVC_CONSENSUS_OPTS "/d2ssaoptimizer-")
    endif()
    set_source_files_properties(consensus/simplex/consensus.cpp PROPERTIES
      COMPILE_OPTIONS "${TOS_MSVC_CONSENSUS_OPTS}")
  endif()
endif()

target_include_directories(validator PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
  ${OPENSSL_INCLUDE_DIR}
)

target_include_directories(validator-disk PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
  ${OPENSSL_INCLUDE_DIR}
  )

target_include_directories(validator-hardfork PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
  ${OPENSSL_INCLUDE_DIR}
  )

target_include_directories(full-node PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
  ${OPENSSL_INCLUDE_DIR}
  )

target_link_libraries(validator PRIVATE validator-common validator-db tos_validator)
# The consensus bus exposes the post-quantum consensus signer/key types and signs and
# verifies with them, so consumers linking `validator` need these transitively.
target_link_libraries(validator PUBLIC tos_pq_consensus_signer tos_pq_consensus tos_mldsa44)
target_link_libraries(validator PUBLIC validator-measurement)
target_link_libraries(validator PUBLIC validator-registry)

# The own-decision log, a library of its own so that the operator key tool can write the
# genesis ceremony's ledger with the same code the node reads it with.
add_library(tos_signing_ledger STATIC consensus/signing-ledger.cpp consensus/signing-ledger.h)
target_include_directories(tos_signing_ledger PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/consensus)
target_link_libraries(tos_signing_ledger PUBLIC tdactor tdutils tos_crypto_core)
target_link_libraries(validator PUBLIC tos_signing_ledger)

target_link_libraries(validator-disk PRIVATE validator-common validator-db)
# Its manager holds post-quantum consensus custody, which consults the signer's registry of
# retired keys; consumers inherit the dependency from here.
target_link_libraries(validator-disk PUBLIC tos_pq_consensus_signer tos_pq_consensus)

target_link_libraries(validator-hardfork PRIVATE validator-common validator-db)
# Its manager holds post-quantum consensus custody, which consults the signer's registry of
# retired keys; consumers inherit the dependency from here.
target_link_libraries(validator-hardfork PUBLIC tos_pq_consensus_signer tos_pq_consensus)

target_link_libraries(full-node PUBLIC validator-state-download-budget)
target_link_libraries(full-node PUBLIC validator-nodeinfo-receiver)
target_link_libraries(full-node PUBLIC validator-nodeinfo-sender)
target_link_libraries(full-node PUBLIC validator-measurement)
target_link_libraries(full-node PUBLIC validator-isolation-policy)
target_link_libraries(full-node PRIVATE tdactor adnl tl_api dht tdfec overlay tos_db)
if (TOS_INTERNAL_ANSWER_FAULT_INJECTION)
  target_link_libraries(full-node PUBLIC validator-test-downloads)
endif()
