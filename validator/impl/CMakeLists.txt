set(TOS_VALIDATOR_SOURCE
  accept-block.cpp
  block.cpp
  check-proof.cpp
  collator.cpp
  config.cpp
  external-message.cpp
  ext-message-checker.cpp
  ext-message-pool.cpp
  fabric.cpp
  ihr-message.cpp
  liteserver.cpp
  message-queue.cpp
  out-msg-queue-proof.cpp
  proof.cpp
  shard.cpp
  top-shard-descr.cpp
  validate-query.cpp

  accept-block.hpp
  block.hpp
  check-proof.hpp
  collator-impl.h
  config.hpp
  external-message.hpp
  ext-message-checker.hpp
  ext-message-pool.hpp
  ext-message-admission-budget.hpp
  ihr-message.hpp
  liteserver.hpp
  liteserver-cache.hpp
  message-queue.hpp
  out-msg-queue-proof.hpp
  proof.hpp
  shard.hpp
  top-shard-descr.hpp
  validate-query.hpp)

add_library(tos_validator STATIC ${TOS_VALIDATOR_SOURCE})

# Structural ingress parsing is shared with tests without pulling in node actors.
add_library(tos_external_message_parser STATIC external-message-parser.cpp)
target_include_directories(tos_external_message_parser PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/../..
  ${CMAKE_CURRENT_SOURCE_DIR}/..
)
target_link_libraries(tos_external_message_parser PUBLIC tos_crypto tos_block tdutils tdactor tl_api)
target_link_libraries(tos_validator PRIVATE tos_external_message_parser PUBLIC metrics)
target_link_libraries(tos_validator PUBLIC validator-nodeinfo-lite)

target_compile_options(tos_validator PRIVATE
  $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wno-cast-qual>
  $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wno-deprecated-literal-operator>
)

target_include_directories(tos_validator PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/..
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>/../crypto
  ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(tos_validator PRIVATE tdutils tdactor adnl tl_api tl_lite_api tl-lite-utils dht tdfec
  overlay tos_crypto tos_block)
