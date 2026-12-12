# The same verifier can be tested without building the node.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  cmake_minimum_required(VERSION 3.16)
  project(tos_pq_verifier LANGUAGES C CXX)
  enable_testing()
endif()

# The backend is vendored under third-party/, like every other dependency here,
# so configuring this repository never reaches the network. See its PROVENANCE.md
# for the upstream revision and what was imported.
set(TOS_MLDSA_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third-party/mldsa-native")
if(NOT EXISTS "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
  message(FATAL_ERROR "Vendored ML-DSA backend is missing: ${TOS_MLDSA_SOURCE_DIR}")
endif()

add_library(tos_mldsa_native STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_mldsa_native PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES
  POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_mldsa_native PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
  "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa_native PRIVATE MLD_CONFIG_FILE="mldsa44-config.h")

add_library(tos_mldsa44 STATIC mldsa44.cpp)
set_target_properties(tos_mldsa44 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_mldsa44 PUBLIC cxx_std_17)
target_include_directories(tos_mldsa44 PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>" "$<INSTALL_INTERFACE:include/tos/pq>"
  PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa44 PRIVATE MLD_CONFIG_FILE="mldsa44-config.h")
target_link_libraries(tos_mldsa44 PRIVATE tos_mldsa_native)

add_library(tos_mldsa65_native STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_mldsa65_native PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES
  POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_mldsa65_native PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
  "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa65_native PRIVATE MLD_CONFIG_FILE="mldsa65-config.h")

add_library(tos_mldsa65 STATIC mldsa65.cpp)
set_target_properties(tos_mldsa65 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_mldsa65 PUBLIC cxx_std_17)
target_include_directories(tos_mldsa65 PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>" "$<INSTALL_INTERFACE:include/tos/pq>"
  PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa65 PRIVATE MLD_CONFIG_FILE="mldsa65-config.h")
target_link_libraries(tos_mldsa65 PRIVATE tos_mldsa65_native)

add_library(tos_mldsa87_native STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_mldsa87_native PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES
  POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_mldsa87_native PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
  "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa87_native PRIVATE MLD_CONFIG_FILE="mldsa87-config.h")

add_library(tos_mldsa87 STATIC mldsa87.cpp)
set_target_properties(tos_mldsa87 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_mldsa87 PUBLIC cxx_std_17)
target_include_directories(tos_mldsa87 PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>" "$<INSTALL_INTERFACE:include/tos/pq>"
  PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_mldsa87 PRIVATE MLD_CONFIG_FILE="mldsa87-config.h")
target_link_libraries(tos_mldsa87 PRIVATE tos_mldsa87_native)

# PQ-native consensus identity primitives: consensus algorithm id, key/signature
# value types, stable key-id derivation, structural bounds. Verify-only; the signer is
# a separate target.
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
# Imported library paths alone order linking, not generation of their headers.
# Follow the source-built dependency before compiling every PQ consumer.
if(TARGET OpenSSL)
  add_dependencies(OpenSSL::Crypto OpenSSL)
endif()
add_library(tos_pq_consensus STATIC pq-consensus.cpp)
set_target_properties(tos_pq_consensus PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_pq_consensus PUBLIC cxx_std_20)
target_include_directories(tos_pq_consensus PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>" "$<INSTALL_INTERFACE:include/tos/pq>")
target_link_libraries(tos_pq_consensus PUBLIC tos_mldsa44 PRIVATE tos_mldsa87 tos_mldsa65 OpenSSL::Crypto)

# Validator CONSENSUS PQ signer: a separate sign-enabled backend (own namespace),
# never linked into the consensus verify path or the ADNL keyring.
add_library(tos_pq_consensus_signer_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_pq_consensus_signer_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_pq_consensus_signer_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_pq_consensus_signer_backend PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_library(tos_pq_consensus_signer87_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_pq_consensus_signer87_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_pq_consensus_signer87_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_pq_consensus_signer87_backend PRIVATE MLD_CONFIG_FILE="consensus-signer87-config.h")

add_library(tos_pq_consensus_signer65_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_pq_consensus_signer65_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_pq_consensus_signer65_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_pq_consensus_signer65_backend PRIVATE MLD_CONFIG_FILE="consensus-signer65-config.h")

add_library(tos_pq_consensus_signer STATIC consensus-pq-signer.cpp consensus-key-file.cpp)
set_target_properties(tos_pq_consensus_signer PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_pq_consensus_signer PUBLIC cxx_std_20)
target_include_directories(tos_pq_consensus_signer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_pq_consensus_signer PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
# consensus-key-file.h includes OpenSSL headers, so every consumer needs them from the
# OpenSSL this links, not from whatever the system search path holds.
target_link_libraries(tos_pq_consensus_signer PUBLIC tos_pq_consensus OpenSSL::Crypto
                      PRIVATE tos_pq_consensus_signer_backend tos_pq_consensus_signer87_backend tos_pq_consensus_signer65_backend)

# The engine's exclusive hold on the consensus key files it signs with. Only the engine
# links it; the operator tools that read a seed offline do not take the lock.
add_library(tos_pq_consensus_key_lock STATIC consensus-key-lock.cpp)
set_target_properties(tos_pq_consensus_key_lock PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_pq_consensus_key_lock PUBLIC cxx_std_20)
target_include_directories(tos_pq_consensus_key_lock PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tos_pq_consensus_key_lock PUBLIC tos_pq_consensus_signer)

# The same signer for tests that need to move the key deadline's wall clock. Only this
# library is compiled with TOS_PQ_SIGNER_TEST_CLOCK; the production library above has no
# clock seam, which the pq-signer-no-test-clock test (root CMakeLists.txt) checks.
add_library(tos_pq_consensus_signer_test_clock STATIC consensus-pq-signer.cpp consensus-key-file.cpp)
set_target_properties(tos_pq_consensus_signer_test_clock PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_pq_consensus_signer_test_clock PUBLIC cxx_std_20)
target_include_directories(tos_pq_consensus_signer_test_clock PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
                           PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_pq_consensus_signer_test_clock PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h"
                           PUBLIC TOS_PQ_SIGNER_TEST_CLOCK=1)
target_link_libraries(tos_pq_consensus_signer_test_clock PUBLIC tos_pq_consensus OpenSSL::Crypto
                      PRIVATE tos_pq_consensus_signer_backend tos_pq_consensus_signer87_backend tos_pq_consensus_signer65_backend)


# Provisioning for the node's consensus key. It links the same library the node loads
# the key with, so the two cannot disagree about what a valid key file is, and the
# engine's own TL schema for the node configuration it edits, so it cannot write a
# configuration the engine would read differently. The standalone verifier build has no
# TL schema, and no tool.
if(TARGET tl_api)
  add_executable(tos-pq-consensus-key "${CMAKE_CURRENT_SOURCE_DIR}/consensus-key-tool.cpp"
                 "${CMAKE_CURRENT_SOURCE_DIR}/consensus-node-config.cpp")
  set_target_properties(tos-pq-consensus-key PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  # The tool includes OpenSSL headers itself; link the same OpenSSL::Crypto target so its
  # headers come from the library it links, not from whatever the system search path holds.
  target_link_libraries(tos-pq-consensus-key PRIVATE tos_pq_consensus_signer tos_pq_consensus tl_api tdutils
                        tos_signing_ledger OpenSSL::Crypto)
  # A directory flush that fails after the rename is reached through this shim, which
  # makes fsync on a directory fail while the test asks it to; the same shim makes a
  # directory read fail, for the genesis ceremony's session check. LD_PRELOAD is a Linux
  # mechanism here; elsewhere the test runs without that one case. The shim is test-only:
  # it is outside the default build and is built through all-tests (or by name), never
  # as part of the tool.
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(test-fsync-dir-failure-shim SHARED EXCLUDE_FROM_ALL
                "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-mldsa44/fsync-dir-failure-shim.cpp")
    target_link_libraries(test-fsync-dir-failure-shim PRIVATE ${CMAKE_DL_LIBS})
    if(TARGET all-tests)
      add_dependencies(all-tests test-fsync-dir-failure-shim)
    endif()
    set(CONSENSUS_KEY_TOOL_SHIM_ARGS --fsync-shim "$<TARGET_FILE:test-fsync-dir-failure-shim>")
  else()
    set(CONSENSUS_KEY_TOOL_SHIM_ARGS)
  endif()
  add_test(NAME consensus-key-tool
           COMMAND "${CMAKE_COMMAND}" -E env python3
                   "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-mldsa44/consensus_key_tool_test.py"
                   --tool "$<TARGET_FILE:tos-pq-consensus-key>" ${CONSENSUS_KEY_TOOL_SHIM_ARGS})
endif()

set(PQ_TEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-mldsa44")
add_executable(test-pq-mldsa44-wrapper "${PQ_TEST_DIR}/test.cpp")
target_link_libraries(test-pq-mldsa44-wrapper PRIVATE tos_mldsa44)

add_executable(test-pq-consensus "${PQ_TEST_DIR}/pq-consensus-test.cpp")
set_target_properties(test-pq-consensus PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-pq-consensus PRIVATE tos_pq_consensus)
add_test(NAME pq-consensus COMMAND test-pq-consensus)

add_executable(test-consensus-key-file "${PQ_TEST_DIR}/consensus-key-file-test.cpp")
set_target_properties(test-consensus-key-file PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-consensus-key-file PRIVATE tos_pq_consensus_signer tos_pq_consensus)
add_test(NAME consensus-key-file COMMAND test-consensus-key-file)

# Two processes cannot both hold one consensus key file; one process shares its own lock.
add_executable(test-consensus-key-lock "${PQ_TEST_DIR}/consensus-key-lock-test.cpp")
set_target_properties(test-consensus-key-lock PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-consensus-key-lock PRIVATE tos_pq_consensus_key_lock tos_pq_consensus_signer tos_pq_consensus)
add_test(NAME consensus-key-lock COMMAND test-consensus-key-lock)

add_executable(test-pq-signer "${PQ_TEST_DIR}/pq-signer-test.cpp")
set_target_properties(test-pq-signer PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-pq-signer PRIVATE tos_pq_consensus_signer tos_pq_consensus tos_mldsa44)
add_test(NAME pq-signer COMMAND test-pq-signer)
if(TARGET tos_crypto)
  target_sources(tos_crypto PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../vm/pqops.cpp")
  target_link_libraries(tos_crypto PRIVATE tos_mldsa44 tos_mldsa65 tos_mldsa87)
  add_executable(test-pq-mldsa44 "${PQ_TEST_DIR}/test.cpp")
  add_executable(test-pq-bytes "${PQ_TEST_DIR}/pq-bytes-test.cpp")
  set_target_properties(test-pq-bytes PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-bytes PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-pq-bytes PRIVATE PQ_BYTES_VECTORS="${PQ_TEST_DIR}/pq-bytes-vectors.txt")
  add_test(NAME pq-bytes COMMAND test-pq-bytes)
  add_executable(test-pq-vote-body "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/vote-body-test.cpp")
  set_target_properties(test-pq-vote-body PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-vote-body PRIVATE tos_block tos_crypto)
  add_test(NAME pq-vote-body COMMAND test-pq-vote-body)
  add_executable(validator-set-hash-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-set-hash-vectors-gen.cpp")
  set_target_properties(validator-set-hash-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(validator-set-hash-vectors-gen PRIVATE tos_block tos_crypto keys)
  add_executable(validator-session-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-session-vectors-gen.cpp")
  set_target_properties(validator-session-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(validator-session-vectors-gen PRIVATE tos_block tos_crypto keys tl-utils)
  add_executable(validator-session-derivation-vectors-gen
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-session-derivation-vectors-gen.cpp")
  set_target_properties(validator-session-derivation-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_include_directories(validator-session-derivation-vectors-gen PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../common")
  target_link_libraries(validator-session-derivation-vectors-gen PRIVATE validator tos_block tos_crypto tl-utils)
  target_compile_definitions(validator-session-derivation-vectors-gen PRIVATE
    SHARD_STATE_BOC_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../tosctl/src/block/src/tests/data/shard_state.boc")
  add_test(NAME validator-session-derivation
    COMMAND validator-session-derivation-vectors-gen
            "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-session-derivation-vectors.tsv")
  foreach(check_name param30 global-id local-override governing-snapshot session-path constructor-selection
                     manager-assembly state-global-id)
    add_test(NAME validator-session-${check_name}
      COMMAND validator-session-derivation-vectors-gen
              "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-session-derivation-vectors.tsv"
              ${check_name})
  endforeach()
  add_executable(validator-set-cases-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-set-cases-gen.cpp")
  set_target_properties(validator-set-cases-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(validator-set-cases-gen PRIVATE tos_block tos_crypto keys)
  add_executable(test-config43 "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/config43-test.cpp")
  set_target_properties(test-config43 PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-config43 PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-config43 PRIVATE
    CONFIG43_VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/config43-vectors.tsv")
  add_test(NAME config43-vectors COMMAND test-config43)
  # Descriptors and the verdicts the node reaches about them.
  add_executable(descriptor-verdict-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/descriptor-verdict-vectors-gen.cpp")
  set_target_properties(descriptor-verdict-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(descriptor-verdict-vectors-gen PRIVATE tos_block tos_crypto keys)
  # The bytes each post-quantum authorisation signs.
  add_executable(authorisation-preimage-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/authorisation-preimage-vectors-gen.cpp")
  set_target_properties(authorisation-preimage-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(authorisation-preimage-vectors-gen PRIVATE tos_block tos_crypto)
  add_executable(vote-carrier-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/vote-carrier-vectors-gen.cpp")
  set_target_properties(vote-carrier-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(vote-carrier-vectors-gen PRIVATE tos_block tos_crypto)
  add_executable(test-authorisation-preimage "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/authorisation-preimage-test.cpp")
  set_target_properties(test-authorisation-preimage PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-authorisation-preimage PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-authorisation-preimage PRIVATE
    AUTHORISATION_PREIMAGE_VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/authorisation-preimage-vectors.tsv")
  add_test(NAME authorisation-preimage-vectors COMMAND test-authorisation-preimage)
  add_executable(test-vote-carrier "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/vote-carrier-test.cpp")
  set_target_properties(test-vote-carrier PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-vote-carrier PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-vote-carrier PRIVATE
    VOTE_CARRIER_VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/vote-carrier-vectors.tsv"
    VOTE_CARRIER_TOOLING_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/vote-carrier-vectors-tooling.tsv")
  add_test(NAME vote-carrier-vectors COMMAND test-vote-carrier)
  # The one routine the node and the operator tool both call to sign a stake.
  add_executable(test-stake-authorisation "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/stake-authorisation-test.cpp")
  set_target_properties(test-stake-authorisation PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-stake-authorisation PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus)
  add_test(NAME stake-authorisation COMMAND test-stake-authorisation)
  # What a post-quantum Simplex vote and certificate cost on the wire and the CPU,
  # measured on the real signer and the real consensus TL before consensus is converted.
  add_executable(simplex-carrier-measure "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/simplex-carrier-measure.cpp")
  set_target_properties(simplex-carrier-measure PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(simplex-carrier-measure PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl-utils)
  # The frozen Simplex carrier hard bound and its max/max+1 gate.
  add_executable(test-simplex-carrier-bound "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/simplex-carrier-bound-test.cpp")
  set_target_properties(test-simplex-carrier-bound PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-simplex-carrier-bound PRIVATE tos_block tos_crypto tos_mldsa44 tl_api tl-utils)
  add_test(NAME simplex-carrier-bound COMMAND test-simplex-carrier-bound)
  add_test(NAME simplex-carrier-transport-source
    COMMAND "${CMAKE_COMMAND}" -E env python3
            "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/check-simplex-carrier-transport.py")
  set_tests_properties(simplex-carrier-transport-source PROPERTIES LABELS "source-guard")
  # Exact cell/BOC and network-TL costs of the persisted post-quantum finality carrier.
  add_executable(block-signature-carrier-measure
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-measure.cpp")
  set_target_properties(block-signature-carrier-measure PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(block-signature-carrier-measure PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils tl-lite-utils)
  target_include_directories(block-signature-carrier-measure PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(block-signature-carrier-measure PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
  target_compile_definitions(block-signature-carrier-measure PRIVATE
    MEASUREMENTS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-measurements.tsv"
    TOS_API_SCHEMA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../tl/generate/scheme/tos_api.tl"
    LITE_API_SCHEMA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../tl/generate/scheme/lite_api.tl")
  add_test(NAME block-signature-carrier-measure COMMAND block-signature-carrier-measure)
  add_executable(test-block-signature-carrier-bound
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-bound-test.cpp")
  set_target_properties(test-block-signature-carrier-bound PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-block-signature-carrier-bound PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl-utils tl_lite_api)
  target_include_directories(test-block-signature-carrier-bound PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-block-signature-carrier-bound PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
  add_test(NAME block-signature-carrier-bound COMMAND test-block-signature-carrier-bound)
  # Production admission limits for every route that will carry the persisted signature object.
  add_executable(test-block-signature-carrier-routes
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-routes-test.cpp")
  set_target_properties(test-block-signature-carrier-routes PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-block-signature-carrier-routes PRIVATE tl_api tl-utils)
  target_compile_definitions(test-block-signature-carrier-routes PRIVATE
    ROUTES_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-routes.tsv"
    MEASUREMENTS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-measurements.tsv"
    SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/../..")
  add_test(NAME block-signature-carrier-routes COMMAND test-block-signature-carrier-routes)
  # Design section 6.5's node and lite capacity gates.  The code names describe
  # their subjects and intentionally do not carry execution-plan stage labels.
  add_executable(test-pq-carrier-capacity
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-carrier-capacity-test.cpp")
  set_target_properties(test-pq-carrier-capacity PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-carrier-capacity PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils tl-lite-utils overlay adnl)
  target_include_directories(test-pq-carrier-capacity PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-pq-carrier-capacity PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h"
    ROUTES_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-routes.tsv"
    MEASUREMENTS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-measurements.tsv")
  add_test(NAME pq-node-finality-carrier-capacity COMMAND test-pq-carrier-capacity node)
  add_test(NAME pq-lite-forward-proof-carrier-capacity COMMAND test-pq-carrier-capacity lite)
  add_executable(test-pq-broadcast-semantics
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-broadcast-semantics-test.cpp")
  set_target_properties(test-pq-broadcast-semantics PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-broadcast-semantics PRIVATE full-node tos_validator tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl-utils overlay)
  target_include_directories(test-pq-broadcast-semantics PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa"
    "${CMAKE_CURRENT_SOURCE_DIR}/../.." "${CMAKE_CURRENT_SOURCE_DIR}/../../common")
  target_compile_definitions(test-pq-broadcast-semantics PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h"
    ROUTES_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/block-signature-carrier-routes.tsv")
  add_test(NAME pq-broadcast-semantic-roundtrip COMMAND test-pq-broadcast-semantics)
  add_executable(test-pq-signature-tl-vectors
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-signature-tl-vectors-test.cpp")
  set_target_properties(test-pq-signature-tl-vectors PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-signature-tl-vectors PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils tl-lite-utils)
  target_include_directories(test-pq-signature-tl-vectors PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-pq-signature-tl-vectors PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h"
    VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-signature-tl-vectors.txt")
  add_test(NAME pq-signature-tl-vectors COMMAND test-pq-signature-tl-vectors)
  add_executable(test-pq-block-signature-vectors
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-block-signature-vectors-test.cpp")
  set_target_properties(test-pq-block-signature-vectors PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-block-signature-vectors PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils)
  target_include_directories(test-pq-block-signature-vectors PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-pq-block-signature-vectors PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
  target_compile_definitions(test-pq-block-signature-vectors PRIVATE
    VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-block-signature-vectors.txt")
  add_test(NAME pq-block-signature-vectors COMMAND test-pq-block-signature-vectors)
  add_executable(test-pq-block-signature-conformance
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-block-signature-conformance-test.cpp")
  set_target_properties(test-pq-block-signature-conformance PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-block-signature-conformance PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils)
  target_include_directories(test-pq-block-signature-conformance PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-pq-block-signature-conformance PRIVATE
    MLD_CONFIG_FILE="consensus-signer-config.h"
    NONCANONICAL_LABEL_BOC="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/data/finality-noncanonical-label.boc")
  add_test(NAME pq-block-signature-conformance COMMAND test-pq-block-signature-conformance)
  add_test(NAME pq-finality-boundary-source
    COMMAND "${CMAKE_COMMAND}" -E env python3
            ${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/check-pq-finality-boundary.py)
  set_tests_properties(pq-finality-boundary-source PROPERTIES LABELS "source-guard")
  add_executable(test-pq-block-signature-no-legacy
    "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/pq-block-signature-no-legacy-test.cpp")
  set_target_properties(test-pq-block-signature-no-legacy PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-pq-block-signature-no-legacy PRIVATE tos_block tos_crypto tos_mldsa44
    tos_pq_consensus_signer tos_pq_consensus tl_api tl_lite_api tl-utils)
  target_include_directories(test-pq-block-signature-no-legacy PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
  target_compile_definitions(test-pq-block-signature-no-legacy PRIVATE
    MLD_CONFIG_FILE="consensus-signer-config.h")
  add_test(NAME pq-block-signature-no-legacy COMMAND test-pq-block-signature-no-legacy)
  # Configuration parameter 43 encodings both implementations must read identically.
  add_executable(config43-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/config43-vectors-gen.cpp")
  set_target_properties(config43-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(config43-vectors-gen PRIVATE tos_block tos_crypto)
  # What a post-quantum validator set and elector cost in masterchain account state,
  # measured before contract storage is designed around a shape that may not fit.
  add_executable(validator-state-measure "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-state-measure.cpp")
  set_target_properties(validator-state-measure PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(validator-state-measure PRIVATE tos_block tos_crypto keys)
  add_executable(test-validator-identity "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-identity-test.cpp")
  set_target_properties(test-validator-identity PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-validator-identity PRIVATE tos_block tos_crypto keys tl-utils)
  target_compile_definitions(test-validator-identity PRIVATE
    SET_HASH_VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-set-hash-vectors.txt"
    SET_CASES_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-set-cases.txt"
    FROZEN_CONSTANTS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/frozen-constants.tsv")
  add_test(NAME validator-identity COMMAND test-validator-identity)
  add_executable(validator-descr-vectors-gen "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-descr-vectors-gen.cpp")
  set_target_properties(validator-descr-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(validator-descr-vectors-gen PRIVATE tos_block tos_crypto)
  add_executable(test-validator-descr-tags "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-descr-tags-test.cpp")
  set_target_properties(test-validator-descr-tags PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(test-validator-descr-tags PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-validator-descr-tags PRIVATE
    DESCR_TAGS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-native/validator-descr-tags.tsv")
  add_test(NAME validator-descr-tags COMMAND test-validator-descr-tags)
  add_executable(pq-bytes-vectors-gen "${PQ_TEST_DIR}/pq-bytes-vectors-gen.cpp")
  set_target_properties(pq-bytes-vectors-gen PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_link_libraries(pq-bytes-vectors-gen PRIVATE tos_block tos_crypto)
  target_compile_definitions(test-pq-mldsa44 PRIVATE TOS_PQ_TEST_VM=1)
  target_link_libraries(test-pq-mldsa44 PRIVATE tos_crypto tos_mldsa44 tos_pq_consensus_signer)
  add_executable(test-pq-v16-parity "${PQ_TEST_DIR}/../pq-readiness/parity.cpp")
  target_link_libraries(test-pq-v16-parity PRIVATE tos_crypto)
endif()

install(FILES "${TOS_MLDSA_SOURCE_DIR}/LICENSE"
  DESTINATION share/tos/licenses/mldsa-native)

# Fixed original Falcon profile. The verifier target is integer-only.
set(TOS_FALCON_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third-party/falcon-reference")
add_library(tos_falcon512_native STATIC falcon512-native.c
  "${TOS_FALCON_SOURCE_DIR}/codec.c" "${TOS_FALCON_SOURCE_DIR}/common.c"
  "${TOS_FALCON_SOURCE_DIR}/shake.c" "${TOS_FALCON_SOURCE_DIR}/vrfy.c")
set_target_properties(tos_falcon512_native PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_falcon512_native PRIVATE "${TOS_FALCON_SOURCE_DIR}")
target_compile_definitions(tos_falcon512_native PRIVATE FALCON_FPEMU=1 FALCON_FPNATIVE=0
  FALCON_AVX2=0 FALCON_FMA=0 FALCON_PREFIX=tos_falcon_inner)
add_library(tos_falcon512 STATIC falcon512.cpp)
target_compile_features(tos_falcon512 PUBLIC cxx_std_17)
set_target_properties(tos_falcon512 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_falcon512 PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>" "$<INSTALL_INTERFACE:include/tos/pq>")
target_link_libraries(tos_falcon512 PRIVATE tos_falcon512_native)
add_library(tos_lms_fee STATIC lms-fee.cpp)
target_compile_features(tos_lms_fee PUBLIC cxx_std_17)
set_target_properties(tos_lms_fee PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_lms_fee PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>")
target_link_libraries(tos_lms_fee PRIVATE OpenSSL::Crypto)
# PROTOTYPE rescue root: Pure SLH-DSA-SHA2-128s verification only. See the import's PROVENANCE.md.
set(TOS_SLHDSA_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third-party/slhdsa-c")
# SHA-256 backend of the SLH-DSA verifier. Either switch ON builds crypto/pq/slhdsa-sha256.c (a
# hardware compression with a portable fallback chosen at run time) in place of the imported
# sha2_256.c; the hashes are the same either way. TOS_SLHDSA_SHA_NI is the x86-64 SHA-NI backend,
# default on for x86-64 Linux and macOS with GCC or Clang; TOS_SLHDSA_ARMV8_SHA2 is the ARMv8 SHA2 backend,
# default on for Linux aarch64 with GCC or Clang and for macOS on Apple silicon. Both are off
# elsewhere. The environment variable
# of the same name sets each default, so the CMake and Cargo builds follow one switch.
if(DEFINED ENV{TOS_SLHDSA_SHA_NI})
  set(TOS_SLHDSA_SHA_NI_DEFAULT "$ENV{TOS_SLHDSA_SHA_NI}")
elseif(CMAKE_SYSTEM_NAME MATCHES "^(Linux|Darwin)$" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$"
       AND CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
  set(TOS_SLHDSA_SHA_NI_DEFAULT ON)
else()
  set(TOS_SLHDSA_SHA_NI_DEFAULT OFF)
endif()
option(TOS_SLHDSA_SHA_NI "SLH-DSA verifier uses the SHA-NI SHA-256 backend" ${TOS_SLHDSA_SHA_NI_DEFAULT})
if(TOS_SLHDSA_SHA_NI)
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$" OR NOT CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$"
     OR NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
    message(FATAL_ERROR "TOS_SLHDSA_SHA_NI needs an x86-64 target and GCC or Clang")
  endif()
  # The SHA-NI transform is vendored unchanged (third-party/bitcoin-sha256/PROVENANCE.md) and
  # built as its upstream builds it; only that file gets the instruction-set flags.
  set(TOS_SHA256_SHANI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third-party/bitcoin-sha256")
  set(TOS_SHA256_SHANI_SOURCE "${TOS_SHA256_SHANI_DIR}/sha256_x86_shani.cpp")
  set_source_files_properties("${TOS_SHA256_SHANI_SOURCE}" PROPERTIES
    COMPILE_DEFINITIONS "ENABLE_SSE41;ENABLE_X86_SHANI"
    COMPILE_OPTIONS "-msse4.1;-msse4;-msha"
    INCLUDE_DIRECTORIES "${TOS_SHA256_SHANI_DIR}")
  set(TOS_SLHDSA_SHA256_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/slhdsa-sha256.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/slhdsa-sha256-shani.cpp" "${TOS_SHA256_SHANI_SOURCE}")
else()
  set(TOS_SLHDSA_SHA256_SOURCES "${TOS_SLHDSA_SOURCE_DIR}/sha2_256.c")
endif()
if(DEFINED ENV{TOS_SLHDSA_ARMV8_SHA2})
  set(TOS_SLHDSA_ARMV8_SHA2_DEFAULT "$ENV{TOS_SLHDSA_ARMV8_SHA2}")
elseif(CMAKE_SYSTEM_NAME MATCHES "^(Linux|Darwin)$" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$"
       AND CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
  set(TOS_SLHDSA_ARMV8_SHA2_DEFAULT ON)
else()
  set(TOS_SLHDSA_ARMV8_SHA2_DEFAULT OFF)
endif()
option(TOS_SLHDSA_ARMV8_SHA2 "SLH-DSA verifier uses the ARMv8 SHA2 SHA-256 backend" ${TOS_SLHDSA_ARMV8_SHA2_DEFAULT})
if(TOS_SLHDSA_ARMV8_SHA2)
  if(NOT CMAKE_SYSTEM_NAME MATCHES "^(Linux|Darwin)$" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$"
     OR NOT CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$"
     OR NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
    message(FATAL_ERROR "TOS_SLHDSA_ARMV8_SHA2 needs an aarch64 Linux or macOS target and GCC or Clang")
  endif()
  # The ARMv8 SHA2 transform is vendored unchanged (third-party/bitcoin-sha256/PROVENANCE.md) and
  # built as its upstream builds it; only that file gets the instruction-set flag, so every other
  # translation unit keeps the baseline of the build and the binary still starts on a CPU without
  # the extension.
  set(TOS_SHA256_SHANI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third-party/bitcoin-sha256")
  set(TOS_SHA256_ARMV8_SOURCE "${TOS_SHA256_SHANI_DIR}/sha256_arm_shani.cpp")
  set_source_files_properties("${TOS_SHA256_ARMV8_SOURCE}" PROPERTIES
    COMPILE_DEFINITIONS "ENABLE_ARM_SHANI"
    COMPILE_OPTIONS "-march=armv8-a+crypto")
  set(TOS_SLHDSA_SHA256_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/slhdsa-sha256.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/slhdsa-sha256-armv8.cpp" "${TOS_SHA256_ARMV8_SOURCE}")
endif()
message(STATUS "SLH-DSA SHA-256 backend: TOS_SLHDSA_SHA_NI=${TOS_SLHDSA_SHA_NI}")
message(STATUS "SLH-DSA SHA-256 backend: TOS_SLHDSA_ARMV8_SHA2=${TOS_SLHDSA_ARMV8_SHA2}")
add_library(tos_slhdsa_native STATIC "${TOS_SLHDSA_SOURCE_DIR}/slh_dsa.c" "${TOS_SLHDSA_SOURCE_DIR}/slh_sha2.c"
  ${TOS_SLHDSA_SHA256_SOURCES} "${TOS_SLHDSA_SOURCE_DIR}/sha2_512.c")
set_target_properties(tos_slhdsa_native PROPERTIES C_STANDARD 99 CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON
  POSITION_INDEPENDENT_CODE ON)
# Preserve the byte-for-byte imported backend. Its byte packing uses intentional
# narrowing conversions; keep those diagnostics visible without promoting them
# to errors. This exception is private to the upstream C target, not our adapter.
target_compile_options(tos_slhdsa_native PRIVATE
  "$<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wno-error=conversion>")
target_include_directories(tos_slhdsa_native PUBLIC "$<BUILD_INTERFACE:${TOS_SLHDSA_SOURCE_DIR}>")
add_library(tos_slhdsa128s STATIC slhdsa128s.cpp)
target_compile_features(tos_slhdsa128s PUBLIC cxx_std_17)
set_target_properties(tos_slhdsa128s PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_slhdsa128s PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>")
target_link_libraries(tos_slhdsa128s PRIVATE tos_slhdsa_native)
if(TOS_SLHDSA_SHA_NI)
  target_compile_definitions(tos_slhdsa128s PRIVATE TOS_SLHDSA_SHA_NI)
endif()
if(TOS_SLHDSA_ARMV8_SHA2)
  target_compile_definitions(tos_slhdsa128s PRIVATE TOS_SLHDSA_ARMV8_SHA2)
endif()
set(TOS_SLHDSA_TEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-slhdsa")
add_executable(test-pq-slhdsa-vectors "${TOS_SLHDSA_TEST_DIR}/slh-verify-vectors.cpp")
target_link_libraries(test-pq-slhdsa-vectors PRIVATE tos_slhdsa128s)
add_test(NAME pq-slhdsa-vectors COMMAND test-pq-slhdsa-vectors "${TOS_SLHDSA_TEST_DIR}/slh-verify-vectors.txt")
# The work of a verification, counted with the imported implementation's own compression counter:
# the worst-case input must be rejected at exactly the compressions it was built to cost. Its own
# build of the unmodified imported files (the counter needs SLH_EXPERIMENTAL); the production
# archive is not involved.
add_executable(test-pq-slhdsa-work "${TOS_SLHDSA_TEST_DIR}/verify-work.c"
  "${TOS_SLHDSA_SOURCE_DIR}/slh_dsa.c" "${TOS_SLHDSA_SOURCE_DIR}/slh_sha2.c"
  "${TOS_SLHDSA_SOURCE_DIR}/sha2_256.c" "${TOS_SLHDSA_SOURCE_DIR}/sha2_512.c")
set_target_properties(test-pq-slhdsa-work PROPERTIES C_STANDARD 99)
target_include_directories(test-pq-slhdsa-work PRIVATE "${TOS_SLHDSA_SOURCE_DIR}")
target_compile_definitions(test-pq-slhdsa-work PRIVATE SLH_EXPERIMENTAL)
target_compile_options(test-pq-slhdsa-work PRIVATE
  "$<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wno-error=conversion>")
add_test(NAME pq-slhdsa-worst-case-work
  COMMAND test-pq-slhdsa-work "${TOS_SLHDSA_TEST_DIR}/slh-worst-case-vectors.txt" 0 3174)
# Timing only, never a pass/fail threshold: per-verification time on the selected SHA-256 backend
# and, in a hardware-backend build, with the portable path forced. Links its own build of the
# verifier with the forcing hook; the production archive is not involved.
add_executable(bench-pq-slhdsa-verify "${TOS_SLHDSA_TEST_DIR}/verify-bench.c"
  "${TOS_SLHDSA_SOURCE_DIR}/slh_dsa.c" "${TOS_SLHDSA_SOURCE_DIR}/slh_sha2.c" ${TOS_SLHDSA_SHA256_SOURCES}
  "${TOS_SLHDSA_SOURCE_DIR}/sha2_512.c")
set_target_properties(bench-pq-slhdsa-verify PROPERTIES C_STANDARD 99 CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_include_directories(bench-pq-slhdsa-verify PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_SLHDSA_SOURCE_DIR}")
target_compile_options(bench-pq-slhdsa-verify PRIVATE
  "$<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wno-error=conversion>")
if(TOS_SLHDSA_SHA_NI OR TOS_SLHDSA_ARMV8_SHA2)
  target_compile_definitions(bench-pq-slhdsa-verify PRIVATE TOS_SLHDSA_SHA256_TESTING)
  # Links its own testing build of the backend (with the forcing hook) and the imported file
  # under ref_ names; the production archive is not involved.
  add_executable(test-pq-slhdsa-sha256-backend "${TOS_SLHDSA_TEST_DIR}/sha256-backend.c"
    "${TOS_SLHDSA_TEST_DIR}/sha256-reference.c" ${TOS_SLHDSA_SHA256_SOURCES})
  set_target_properties(test-pq-slhdsa-sha256-backend PROPERTIES C_STANDARD 99 CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON)
  target_include_directories(test-pq-slhdsa-sha256-backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
    "${TOS_SLHDSA_SOURCE_DIR}" "${TOS_SLHDSA_TEST_DIR}")
  target_compile_definitions(test-pq-slhdsa-sha256-backend PRIVATE TOS_SLHDSA_SHA256_TESTING)
  target_compile_options(test-pq-slhdsa-sha256-backend PRIVATE
    "$<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wno-error=conversion>")
  add_test(NAME pq-slhdsa-sha256-backend COMMAND test-pq-slhdsa-sha256-backend)
endif()
if(TARGET tos_crypto)
  target_link_libraries(tos_crypto PRIVATE tos_slhdsa128s)
  target_link_libraries(tos_crypto PRIVATE tos_lms_fee)
  target_link_libraries(tos_crypto PRIVATE tos_falcon512)
  add_executable(test-pq-falcon512-parity "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-falcon512/parity.cpp")
  target_link_libraries(test-pq-falcon512-parity PRIVATE tos_crypto)
  add_executable(test-pq-suite-parity "${CMAKE_CURRENT_SOURCE_DIR}/../../test/rescue-fee-gate/suite-parity.cpp")
  target_link_libraries(test-pq-suite-parity PRIVATE tos_crypto)
  add_executable(test-vm-endstate "${CMAKE_CURRENT_SOURCE_DIR}/../../test/rescue-fee-gate/vm-endstate.cpp")
  target_link_libraries(test-vm-endstate PRIVATE tos_crypto)
  add_executable(test-vm-opcode-table "${CMAKE_CURRENT_SOURCE_DIR}/../../test/rescue-fee-gate/vm-opcode-table.cpp")
  target_link_libraries(test-vm-opcode-table PRIVATE tos_crypto)
  add_executable(test-fee-native-cost "${CMAKE_CURRENT_SOURCE_DIR}/../../test/rescue-fee-gate/native-cost.cpp")
  target_link_libraries(test-fee-native-cost PRIVATE tos_crypto)
endif()
install(FILES "${TOS_FALCON_SOURCE_DIR}/LICENSE" DESTINATION share/tos/licenses/falcon-reference)
if(TOS_SLHDSA_SHA_NI OR TOS_SLHDSA_ARMV8_SHA2)
  install(FILES "${TOS_SHA256_SHANI_DIR}/COPYING" DESTINATION share/tos/licenses/bitcoin-sha256)
endif()

if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  # Static SDK consumers need the transitive verifier libraries in the export.
  install(TARGETS tos_mldsa_native tos_mldsa44 tos_mldsa87_native tos_mldsa87 tos_mldsa65_native tos_mldsa65
    tos_pq_consensus
    tos_falcon512_native tos_falcon512 EXPORT Toslib ARCHIVE DESTINATION lib)
  install(FILES mldsa44.h mldsa87.h mldsa65.h pq-consensus.h pq-launch-limits.h falcon512.h falcon512-native.h
    DESTINATION include/tos/pq)
endif()
add_executable(test-falcon512-fuzz "${CMAKE_CURRENT_SOURCE_DIR}/../../test/pq-falcon512/fuzz.c")
target_include_directories(test-falcon512-fuzz PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test-falcon512-fuzz PRIVATE tos_falcon512_native)

# Wallet-only in-memory PQ signing backend. Not linked into node verification.
add_library(tos_wallet_pq_signer_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_wallet_pq_signer_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_wallet_pq_signer_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_wallet_pq_signer_backend PRIVATE MLD_CONFIG_FILE="wallet-signer-config.h")
add_library(tos_wallet_pq87_signer_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_wallet_pq87_signer_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_wallet_pq87_signer_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_wallet_pq87_signer_backend PRIVATE MLD_CONFIG_FILE="wallet-signer87-config.h")
add_library(tos_wallet_pq65_signer_backend STATIC "${TOS_MLDSA_SOURCE_DIR}/mldsa/mldsa_native.c")
set_target_properties(tos_wallet_pq65_signer_backend PROPERTIES C_STANDARD 90 C_STANDARD_REQUIRED YES POSITION_INDEPENDENT_CODE ON)
target_include_directories(tos_wallet_pq65_signer_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_wallet_pq65_signer_backend PRIVATE MLD_CONFIG_FILE="wallet-signer65-config.h")
add_library(tos_wallet_pq_signer STATIC wallet-pq-signer.cpp wallet-pq-signer-c.cpp)
set_target_properties(tos_wallet_pq_signer PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(tos_wallet_pq_signer PUBLIC cxx_std_17)
target_include_directories(tos_wallet_pq_signer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE "${TOS_MLDSA_SOURCE_DIR}/mldsa")
target_compile_definitions(tos_wallet_pq_signer PRIVATE MLD_CONFIG_FILE="wallet-signer-config.h")
target_link_libraries(tos_wallet_pq_signer PRIVATE tos_wallet_pq_signer_backend tos_wallet_pq65_signer_backend
                      tos_wallet_pq87_signer_backend tos_slhdsa_native tos_mldsa44 tos_mldsa65 tos_mldsa87
                      tos_slhdsa128s OpenSSL::Crypto)
add_executable(test-wallet-pq-signer "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-test.cpp")
target_link_libraries(test-wallet-pq-signer PRIVATE tos_wallet_pq_signer tos_mldsa44 tos_slhdsa128s)
add_test(NAME wallet-pq-signer COMMAND test-wallet-pq-signer)
add_executable(test-wallet-pq-signer-c "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-c-test.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-c-header.c")
target_link_libraries(test-wallet-pq-signer-c PRIVATE tos_wallet_pq_signer tos_mldsa44 tos_slhdsa128s)
add_test(NAME wallet-pq-signer-c COMMAND test-wallet-pq-signer-c)
add_executable(test-wallet-pq-signer-rejection "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-rejection-test.cpp")
target_link_libraries(test-wallet-pq-signer-rejection PRIVATE tos_wallet_pq_signer)
add_test(NAME wallet-pq-signer-rejection COMMAND test-wallet-pq-signer-rejection)
add_executable(test-wallet-pq-signer-rng "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-rng-test.cpp")
target_link_libraries(test-wallet-pq-signer-rng PRIVATE tos_wallet_pq_signer)
add_test(NAME wallet-pq-signer-rng COMMAND test-wallet-pq-signer-rng)
# Public fixed-seed fixture only; deliberately not installed as a custody tool.
add_executable(test-wallet-pq-signer-fixture "${CMAKE_CURRENT_SOURCE_DIR}/../../test/wallet-quantum/pq-signer-fixture.cpp")
target_link_libraries(test-wallet-pq-signer-fixture PRIVATE tos_wallet_pq_signer)
