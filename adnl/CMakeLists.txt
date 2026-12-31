#BEGIN internal
if (NOT TOS_ONLY_TOSLIB)
set(ADNL_HEADERS
  adnl-address-list.h
  adnl-address-list.hpp
  adnl-db.h
  adnl-db.hpp
  adnl-channel.h
  adnl-channel.hpp
  adnl-ext-client.h
  adnl-ext-client.hpp
  adnl-ext-connection.hpp
  adnl-ext-server.h
  adnl-ext-server-limits.h
  adnl-ext-server.hpp
  adnl-local-id.h
  adnl-message.h
  adnl-network-manager.h
  adnl-network-manager.hpp
  adnl-node.h
  adnl-packet.h
  adnl-peer-table.h
  adnl-peer-table.hpp
  adnl-peer.h
  adnl-peer.hpp
  adnl-query.h
  adnl-query-answer.h
  adnl-proxy-types.h
  adnl-proxy-types.hpp
  adnl-sender-ex.h
  adnl.h
  quic-endpoints.h
  utils.hpp
)
set(ADNL_SOURCE
  adnl-address-list.cpp
  adnl-db.cpp
  adnl-ext-client.cpp
  adnl-ext-server.cpp
  adnl-ext-connection.cpp
  adnl-local-id.cpp
  adnl-message.cpp
  adnl-network-manager.cpp
  adnl-node.cpp
  adnl-node-id.cpp
  adnl-packet.cpp
  adnl-peer-table.cpp
  adnl-peer-table-quic.cpp
  adnl-peer.cpp
  adnl-query.cpp
  adnl-channel.cpp
  adnl-proxy-types.cpp
  adnl-sender-ex.cpp
  quic-endpoints.cpp
  utils.cpp
  ${ADNL_HEADERS}
)

set(ADNL_TEST_SOURCE
  adnl-test-loopback-implementation.h
  adnl-test-loopback-implementation.cpp
)

#FIXME
set(ADNL_LITE_HEADERS ${ADNL_HEADERS})
endif()
#END internal

set(ADNL_LITE_SOURCE
  adnl-ext-client.cpp
  adnl-ext-connection.cpp
  adnl-query.cpp

  ${ADNL_LITE_HEADERS}
)

#BEGIN internal
if (NOT TOS_ONLY_TOSLIB)
add_library(adnl STATIC ${ADNL_SOURCE})

target_include_directories(adnl PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
target_link_libraries(adnl PUBLIC tdactor tos_crypto tl_api tdnet tddb keys keyring )

add_executable(adnl-pong adnl-pong.cpp)
target_include_directories(adnl-pong PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
target_link_libraries(adnl-pong PUBLIC tdactor tos_crypto tl_api tdnet common tl-utils adnl dht git)

add_executable(tos-adnl-probe tos-adnl-probe.cpp)
target_include_directories(tos-adnl-probe PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
target_link_libraries(tos-adnl-probe PUBLIC tdactor tos_crypto tl_api tdnet common tl-utils adnl rldp2 dht git)

# the direct-path transport sidecar: Unix socket peer credentials and the
# kernel routing table are read the Linux way
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(tos-adnl-transport tos-adnl-transport.cpp)
  target_include_directories(tos-adnl-transport PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
  target_link_libraries(tos-adnl-transport PUBLIC tdactor tos_crypto tl_api tdnet common tl-utils adnl rldp2 dht git)
endif()

add_library(adnltest STATIC ${ADNL_TEST_SOURCE})
target_include_directories(adnltest PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
target_link_libraries(adnltest PUBLIC adnl)

endif()
#END internal

add_library(adnllite STATIC ${ADNL_LITE_SOURCE})

target_include_directories(adnllite PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>)
target_link_libraries(adnllite PUBLIC tdactor tos_crypto tl_lite_api tdnet keys)
