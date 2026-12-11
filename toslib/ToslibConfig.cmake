include("${CMAKE_CURRENT_LIST_DIR}/ToslibTargets.cmake")

if(TARGET Toslib::tos_pq_consensus AND NOT TARGET OpenSSL::Crypto)
  # The static PQ target references OpenSSL::Crypto. The shared JSON target
  # does not need development files, so discovery must remain optional here.
  find_package(OpenSSL QUIET COMPONENTS Crypto)
endif()
