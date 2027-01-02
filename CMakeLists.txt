cmake_minimum_required(VERSION 3.16 FATAL_ERROR)

# Prefer clang — GCC has C++20 compatibility issues with this codebase.
if(NOT DEFINED CMAKE_C_COMPILER AND NOT DEFINED CMAKE_CXX_COMPILER)
  find_program(_CLANG_C   clang)
  find_program(_CLANG_CXX clang++)
  if(_CLANG_C AND _CLANG_CXX)
    set(CMAKE_C_COMPILER   "${_CLANG_C}"   CACHE FILEPATH "C compiler"   FORCE)
    set(CMAKE_CXX_COMPILER "${_CLANG_CXX}" CACHE FILEPATH "C++ compiler" FORCE)
  endif()
endif()

project(TOS VERSION 0.5 LANGUAGES C CXX)
if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
  # This build packages libraries, not iOS application bundles.
  set(CMAKE_MACOSX_BUNDLE OFF)
endif()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Define the two required variables before including the source code for watching a git repository.
# Only set up git tracking if not already done at a higher level
if(NOT TARGET git)
  set(PRE_CONFIGURE_FILE "git.cc.in")
  set(POST_CONFIGURE_FILE "${CMAKE_CURRENT_BINARY_DIR}/git.cc")
  include(git_watcher.cmake)

  # Create a library out of the compiled post-configure file.
  add_library(git STATIC ${POST_CONFIGURE_FILE})
  target_include_directories(git PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  add_dependencies(git check_git)
endif()

# Prevent in-source build
get_filename_component(TOS_REAL_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
get_filename_component(TOS_REAL_BINARY_DIR "${CMAKE_CURRENT_BINARY_DIR}" REALPATH)

if (TOS_REAL_BINARY_DIR STREQUAL TOS_REAL_SOURCE_DIR)
  message("  Out-of-source build should be used to build TOS.")
  message("  You need to remove the files already created by CMake and")
  message("  rerun CMake from a new directory:")
  message("  rm -rf CMakeFiles CMakeCache.txt")
  message("  mkdir build")
  message("  cd build")
  message("  cmake ..")
  message(FATAL_ERROR "In-source build failed.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED TRUE)
set(CMAKE_CXX_EXTENSIONS FALSE)

set(CMAKE_COLOR_DIAGNOSTICS TRUE)

if (CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  set(GCC 1)
elseif (CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(CLANG 1)
elseif (CMAKE_CXX_COMPILER_ID STREQUAL "Intel")
  set(INTEL 1)
elseif (NOT MSVC)
  message(FATAL_ERROR "Compiler isn't supported")
endif()

if (MINGW)
  if (NOT CMAKE_AR OR NOT EXISTS "${CMAKE_AR}")
    find_program(TOS_LLVM_AR NAMES llvm-ar)
    if (TOS_LLVM_AR)
      set(CMAKE_AR "${TOS_LLVM_AR}" CACHE FILEPATH "Archiver" FORCE)
    endif()
  endif()
  if (NOT CMAKE_RANLIB OR NOT EXISTS "${CMAKE_RANLIB}")
    find_program(TOS_LLVM_RANLIB NAMES llvm-ranlib ranlib)
    if (TOS_LLVM_RANLIB)
      set(CMAKE_RANLIB "${TOS_LLVM_RANLIB}" CACHE FILEPATH "Ranlib" FORCE)
    endif()
  endif()
  # OpenSSL static libs need Windows socket/crypto system libs on MinGW.
  link_libraries(ws2_32 crypt32)
endif()

#BEGIN internal
option(BUILD_SHARED_LIBS "Use \"ON\" to build shared libraries instead of static where it's not specified (not recommended)" OFF)
option(USE_EMSCRIPTEN "Use \"ON\" for config building wasm." OFF)
option(TOS_ONLY_TOSLIB "Use \"ON\" to build only toslib." OFF)
if (USE_EMSCRIPTEN)
  set(TOS_ONLY_TOSLIB true)
endif()
if (TOS_ONLY_TOSLIB)
  set(NOT_TOS_ONLY_TOSLIB false)
else()
  set(NOT_TOS_ONLY_TOSLIB true)
endif()
option(TOS_USE_ROCKSDB "Use \"ON\" to enable RocksDb." ${NOT_TOS_ONLY_TOSLIB})
option(TOS_USE_ABSEIL "Use \"ON\" to enable Abseil." ${NOT_TOS_ONLY_TOSLIB})
option(TOS_USE_JEMALLOC "Use \"ON\" to enable JeMalloc." OFF)
option(TOS_STATIC_GSL "Use \"ON\" to link GSL statically, so the binaries do not need the GSL shared library." OFF)
#END internal

option(TOSLIB_ENABLE_JNI "Use \"ON\" to enable JNI-compatible TosLib API.")
option(TOS_USE_ASAN "Use \"ON\" to enable AddressSanitizer." OFF)
option(TOS_USE_TSAN "Use \"ON\" to enable ThreadSanitizer." OFF)
option(TOS_USE_UBSAN "Use \"ON\" to enable UndefinedBehaviorSanitizer." OFF)
option(TOS_USE_COVERAGE "Use \"ON\" to enable code coverage with gcov." OFF)
set(TOS_ARCH "native" CACHE STRING "Architecture, will be passed to -march=")

option(TOS_PRINT_BACKTRACE_ON_CRASH "Attempt to print a backtrace when a fatal signal is caught" ON)
option(TOS_INSERT_GDB_HOOKS "Insert GDB hooks" OFF)

option(TOS_USE_LLD "Use LLD for linking" OFF)

# Detect Threads before activating -fuse-ld=lld so that CMake's internal
# FindThreads compiler probe links against the default system linker. The
# result is cached; subsequent find_package(Threads) calls (e.g. from the
# rocksdb subdirectory) reuse the cache and skip the probe entirely.
set(CMAKE_THREAD_PREFER_PTHREAD ON)
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

if (TOS_USE_LLD)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fuse-ld=lld")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fuse-ld=lld")
    set(CMAKE_MODULE_LINKER_FLAGS "${CMAKE_MODULE_LINKER_FLAGS} -fuse-ld=lld")
endif()

#BEGIN M1 support
EXECUTE_PROCESS( COMMAND uname -m COMMAND tr -d '\n' OUTPUT_VARIABLE ARCHITECTURE )

if ((ARCHITECTURE MATCHES "arm64") AND (CMAKE_SYSTEM_NAME STREQUAL "Darwin") AND
    (CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 13.0)) # only clang 13+ supports cpu=apple-m1
    set(TOS_ARCH "apple-m1")
endif()
#END M1 support

option(TOS_WERROR_BUILD "Use -Werror" OFF)

# If we want to check -Werror build in CI, we want to use it for third party projects as well but we
# don't want to force our warning options on them.
if (TOS_WERROR_BUILD)
  add_compile_options(-Werror)
endif()

# Ensure custom build modules (including OpenSSL/Sodium) are available early for QUIC/crypto checks.
set(CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/CMake" ${CMAKE_MODULE_PATH})
include(BuildOpenSSL)
include(BuildSodium)
include(BuildLZ4)


if (USE_EMSCRIPTEN OR EMSCRIPTEN)
  set(SODIUM_ROOT_DIR ${CMAKE_BINARY_DIR}/3pp_emscripten/libsodium CACHE PATH "Sodium root directory" FORCE)
  if (EXISTS ${SODIUM_ROOT_DIR}/lib/libsodium.a)
    set(SODIUM_LIBRARY_PATH ${SODIUM_ROOT_DIR}/lib/libsodium.a)
    set(SODIUM_INCLUDE_PATH ${SODIUM_ROOT_DIR}/include)
  else()
    set(SODIUM_LIBRARY_PATH ${SODIUM_ROOT_DIR}/src/libsodium/.libs/libsodium.a)
    set(SODIUM_INCLUDE_PATH ${SODIUM_ROOT_DIR}/src/libsodium/include)
  endif()
  set(SODIUM_LIBRARY_RELEASE ${SODIUM_LIBRARY_PATH} CACHE FILEPATH "Sodium release library" FORCE)
  set(SODIUM_LIBRARY_DEBUG ${SODIUM_LIBRARY_PATH} CACHE FILEPATH "Sodium debug library" FORCE)
  set(SODIUM_INCLUDE_DIR ${SODIUM_INCLUDE_PATH} CACHE PATH "Sodium include directory" FORCE)
  set(SODIUM_FOUND TRUE CACHE BOOL "Sodium found" FORCE)
endif()

#message("Add OpenSSL")
#add_subdirectory(third-party/openssl EXCLUDE_FROM_ALL)

if (TOS_USE_ROCKSDB)
  message("Add rocksdb")
  function(rocksdb_scope)
    if (ANDROID)
      set(PORTABLE ON CACHE BOOL "")
    endif()
    set(WITH_GFLAGS OFF CACHE BOOL "")
    set(WITH_TESTS OFF CACHE BOOL "")
    set(WITH_TOOLS OFF CACHE BOOL "")
    set(USE_RTTI ON CACHE BOOL "")
    set(FAIL_ON_WARNINGS OFF CACHE BOOL "")
    set(WITH_ASAN ${TOS_USE_ASAN} CACHE BOOL "")
    set(WITH_TSAN ${TOS_USE_TSAN} CACHE BOOL "")
    set(WITH_UBSAN ${TOS_USE_UBSAN} CACHE BOOL "")
    add_subdirectory(third-party/rocksdb EXCLUDE_FROM_ALL)
    # Broken CMake in rocksdb alters properties it has no business changing.
    set_property(GLOBAL PROPERTY RULE_LAUNCH_COMPILE)
    set_property(GLOBAL PROPERTY RULE_LAUNCH_LINK)
  endfunction()
  rocksdb_scope()
endif()

if (TOS_USE_ASAN)
  add_compile_options(-fsanitize=address)
  add_link_options(-fsanitize=address)
  add_definitions(-DTD_USE_ASAN=1)
endif()
if (TOS_USE_TSAN)
  add_compile_options(-fsanitize=thread)
  add_link_options(-fsanitize=thread)
endif()
if (TOS_USE_UBSAN)
  add_compile_options(-fsanitize=undefined)
  add_link_options(-fsanitize=undefined)
endif()

if (TOS_USE_ABSEIL)
  message("Add abseil-cpp")
  function(abseil_scope)
    set(ABSL_PROPAGATE_CXX_STD TRUE)
    set(CMAKE_POLICY_VERSION_MINIMUM "3.10")
    add_subdirectory(third-party/abseil-cpp EXCLUDE_FROM_ALL)
  endfunction()
  abseil_scope()
  set(ABSL_FOUND 1)
endif()

if (WIN32)
  message("Add wingetopt")
  function(wingetopt_scope)
    set(CMAKE_POLICY_VERSION_MINIMUM "3.10")
    add_subdirectory(third-party/wingetopt EXCLUDE_FROM_ALL)
  endfunction()
  wingetopt_scope()
  set(WINGETOPT_FOUND 1)
endif()

set(CRC32C_BUILD_TESTS OFF CACHE BOOL "Build CRC32C's unit tests")
set(CRC32C_BUILD_BENCHMARKS OFF CACHE BOOL "Build CRC32C's benchmarks")
set(CRC32C_USE_GLOG OFF CACHE BOOL "Build CRC32C's tests with Google Logging")
set(CRC32C_INSTALL OFF CACHE BOOL "Install CRC32C's header and library")
message("Add crc32c")
function(crc32_scope)
  set(CMAKE_POLICY_VERSION_MINIMUM "3.10")
  set(CRC32C_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third-party/crc32c")
  set(CRC32C_SUBDIR_SOURCE "${CRC32C_SOURCE_DIR}")
  set(CRC32C_SUBDIR_BINARY "")
  # crc32c chooses its flags by compiler id, and clang-cl reports Clang while
  # taking MSVC options: a patched copy in the build directory treats it as MSVC.
  if (WIN32 AND CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC")
    set(CRC32C_PATCHED_SOURCE_PARENT "${CMAKE_CURRENT_BINARY_DIR}/third-party-src")
    set(CRC32C_PATCHED_SOURCE_DIR "${CRC32C_PATCHED_SOURCE_PARENT}/crc32c")
    set(CRC32C_SUBDIR_BINARY "${CMAKE_CURRENT_BINARY_DIR}/third-party/crc32c-clang-cl")
    file(REMOVE_RECURSE "${CRC32C_PATCHED_SOURCE_DIR}")
    file(MAKE_DIRECTORY "${CRC32C_PATCHED_SOURCE_PARENT}")
    file(COPY "${CRC32C_SOURCE_DIR}" DESTINATION "${CRC32C_PATCHED_SOURCE_PARENT}")
    set(CRC32C_CMAKE_FILE "${CRC32C_PATCHED_SOURCE_DIR}/CMakeLists.txt")
    include("${CMAKE_CURRENT_SOURCE_DIR}/CMake/PatchCRC32C.cmake")
    set(CRC32C_SUBDIR_SOURCE "${CRC32C_PATCHED_SOURCE_DIR}")
  endif()
  if (NOT MSVC)
    # fix aarch64 build @ crc32c/src/crc32c_arm64_linux_check.h
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-error=address")
  endif()
  if (CRC32C_SUBDIR_BINARY)
    add_subdirectory("${CRC32C_SUBDIR_SOURCE}" "${CRC32C_SUBDIR_BINARY}" EXCLUDE_FROM_ALL)
  else()
    add_subdirectory("${CRC32C_SUBDIR_SOURCE}" EXCLUDE_FROM_ALL)
  endif()
endfunction()
crc32_scope()
set(CRC32C_FOUND 1)

option(USE_LIBRAPTORQ "use libraptorq for tests" OFF)
if (USE_LIBRAPTORQ)
  set(USE_LZ4 OFF CACHE BOOL "use lz4")
  if (CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(CLANG_STDLIB "ON") # for libraptorq
  endif()
  message("Add libraptorq")
  add_subdirectory(third-party/libraptorq EXCLUDE_FROM_ALL)
endif()

option(USE_QUIC "use ngtcp2 QUIC library" ON)
if (USE_QUIC)
  # Set OpenSSL paths to use our custom-built OpenSSL with QUIC support
  # Use CACHE variables to override find_package(OpenSSL) behavior
  if (USE_EMSCRIPTEN OR EMSCRIPTEN)
    set(OPENSSL_ROOT_DIR ${CMAKE_BINARY_DIR}/3pp_emscripten/openssl_em CACHE PATH "OpenSSL root directory" FORCE)
    set(OPENSSL_INCLUDE_DIR ${OPENSSL_ROOT_DIR}/include CACHE PATH "OpenSSL include directory" FORCE)
    set(OPENSSL_CRYPTO_LIBRARY ${OPENSSL_ROOT_DIR}/libcrypto.a CACHE FILEPATH "OpenSSL crypto library" FORCE)
    set(OPENSSL_SSL_LIBRARY ${OPENSSL_ROOT_DIR}/libssl.a CACHE FILEPATH "OpenSSL SSL library" FORCE)
  elseif (ANDROID)
    include(AndroidThirdParty)
    set(OPENSSL_ROOT_DIR ${CMAKE_BINARY_DIR}/third-party/openssl-android-${TOS_ANDROID_OPENSSL_DIR} CACHE PATH "OpenSSL root directory" FORCE)
    set(OPENSSL_INCLUDE_DIR ${OPENSSL_ROOT_DIR}/include CACHE PATH "OpenSSL include directory" FORCE)
    set(OPENSSL_CRYPTO_LIBRARY ${OPENSSL_ROOT_DIR}/libcrypto.a CACHE FILEPATH "OpenSSL crypto library" FORCE)
    set(OPENSSL_SSL_LIBRARY ${OPENSSL_ROOT_DIR}/libssl.a CACHE FILEPATH "OpenSSL SSL library" FORCE)
  elseif (MSVC)
    set(OPENSSL_ROOT_DIR ${CMAKE_BINARY_DIR}/third-party/openssl CACHE PATH "OpenSSL root directory" FORCE)
    set(OPENSSL_INCLUDE_DIR ${OPENSSL_ROOT_DIR}/include CACHE PATH "OpenSSL include directory" FORCE)
    set(OPENSSL_CRYPTO_LIBRARY ${OPENSSL_ROOT_DIR}/lib/libcrypto.lib CACHE FILEPATH "OpenSSL crypto library" FORCE)
    set(OPENSSL_SSL_LIBRARY ${OPENSSL_ROOT_DIR}/lib/libssl.lib CACHE FILEPATH "OpenSSL SSL library" FORCE)
  else()
    set(OPENSSL_ROOT_DIR ${CMAKE_BINARY_DIR}/third-party/openssl CACHE PATH "OpenSSL root directory" FORCE)
    set(OPENSSL_INCLUDE_DIR ${CMAKE_BINARY_DIR}/third-party/openssl/include CACHE PATH "OpenSSL include directory" FORCE)
    set(OPENSSL_CRYPTO_LIBRARY ${CMAKE_BINARY_DIR}/third-party/openssl/lib/libcrypto.a CACHE FILEPATH "OpenSSL crypto library" FORCE)
    set(OPENSSL_SSL_LIBRARY ${CMAKE_BINARY_DIR}/third-party/openssl/lib/libssl.a CACHE FILEPATH "OpenSSL SSL library" FORCE)
  endif()
  set(OPENSSL_LIBRARIES ${OPENSSL_SSL_LIBRARY} ${OPENSSL_CRYPTO_LIBRARY} ${CMAKE_DL_LIBS} ${CMAKE_THREAD_LIBS_INIT}
    CACHE STRING "OpenSSL libraries" FORCE)
  if (MSVC)
    set(OPENSSL_LIBRARIES ${OPENSSL_LIBRARIES} crypt32 CACHE STRING "OpenSSL libraries" FORCE)
  endif()
  set(OPENSSL_FOUND TRUE CACHE BOOL "OpenSSL found" FORCE)

  function(ngtcp2_scope)
    set(BUILD_TESTING OFF)
    message("Add ngtcp2 with custom OpenSSL from ${OPENSSL_ROOT_DIR}")
    if (MINGW)
      # Assume QUIC support for the custom OpenSSL to avoid MSYS2 patching issues.
      set(HAVE_SSL_SET_QUIC_TLS_CBS TRUE CACHE BOOL "OpenSSL QUIC support" FORCE)
    endif()
    add_subdirectory(third-party/ngtcp2 EXCLUDE_FROM_ALL)
    set(NGTCP2_ROOT ${TOS_SOURCE_DIR}/third-party/ngtcp2)
  endfunction()
  ngtcp2_scope()

  # Make sure ngtcp2 libraries depend on OpenSSL being built first
  add_dependencies(ngtcp2 OpenSSL)
  if (TARGET ngtcp2_crypto_quictls)
    add_dependencies(ngtcp2_crypto_quictls OpenSSL)
  endif()
endif ()

message("Add tl-parser")
add_subdirectory(third-party/tl-parser EXCLUDE_FROM_ALL)

message("Add tos")
include(BuildBLST)
include(BuildSECP256K1)
include(BuildLibbacktrace)
include(BuildMHD)
include(BuildZlib)



# Configure CCache if available
find_program(CCACHE_FOUND ccache)
if (CCACHE_FOUND)
  if (NOT DEFINED CMAKE_C_COMPILER_LAUNCHER AND NOT DEFINED CMAKE_CXX_COMPILER_LAUNCHER)
    message(STATUS "Using ccache")
    set(CMAKE_C_COMPILER_LAUNCHER ccache)
    set(CMAKE_CXX_COMPILER_LAUNCHER ccache)
  endif()
else()
  message(STATUS "Could NOT find ccache")
endif()

include(CheckCXXCompilerFlag)

find_package(PkgConfig QUIET)

if (MINGW)
  option(TOS_USE_STATIC_ZLIB "Prefer static zlib on MinGW to avoid runtime DLLs" ON)
  if (TOS_USE_STATIC_ZLIB)
    set(ZLIB_USE_STATIC_LIBS ON)
  endif()
endif()

if (NOT ZLIB_FOUND)
  find_package(ZLIB REQUIRED)
  if (MINGW AND TOS_USE_STATIC_ZLIB AND ZLIB_LIBRARY MATCHES "\\.dll\\.a$")
    get_filename_component(_zlib_lib_dir "${ZLIB_LIBRARY}" DIRECTORY)
    if (EXISTS "${_zlib_lib_dir}/libz.a")
      set(ZLIB_LIBRARY "${_zlib_lib_dir}/libz.a" CACHE FILEPATH "Zlib library" FORCE)
      set(ZLIB_LIBRARIES "${ZLIB_LIBRARY}" CACHE STRING "Zlib libraries" FORCE)
    endif()
    unset(_zlib_lib_dir)
  endif()
else()
  message(STATUS "Using zlib ${ZLIB_LIBRARIES}")
endif()


if (TOS_ARCH AND NOT MSVC)
  CHECK_CXX_COMPILER_FLAG( "-march=${TOS_ARCH}" COMPILER_OPT_ARCH_SUPPORTED )
  if (TOS_ARCH STREQUAL "apple-m1")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -mcpu=${TOS_ARCH}")
  elseif(COMPILER_OPT_ARCH_SUPPORTED)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -march=${TOS_ARCH}")
  elseif(NOT TOS_ARCH STREQUAL "native")
    message(FATAL_ERROR "Compiler doesn't support arch ${TOS_ARCH}")
  endif()
endif()
if (THREADS_HAVE_PTHREAD_ARG)
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -pthread")
endif()

if (TOS_USE_JEMALLOC)
  find_package(jemalloc REQUIRED)
endif()

if (NIX)
  find_package(Secp256k1 REQUIRED)
endif()


set(MEMPROF "" CACHE STRING "Use one of \"ON\", \"FAST\" or \"SAFE\" to enable memory profiling. \
Works under macOS and Linux when compiled using glibc. \
In FAST mode stack is unwinded only using frame pointers, which may fail. \
In SAFE mode stack is unwinded using backtrace function from execinfo.h, which may be very slow. \
By default both methods are used to achieve maximum speed and accuracy")

if (CLANG OR GCC)
  if (MEMPROF)
    check_cxx_compiler_flag(-no-pie CXX_NO_PIE_FLAG)
    if (CXX_NO_PIE_FLAG)
      set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -no-pie")
    elseif (APPLE)
      set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-no_pie")
    endif()
  endif()
endif()

if (MSVC)
  if (CMAKE_CXX_FLAGS_DEBUG MATCHES "/RTC1")
    string(REPLACE "/RTC1" " " CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
  endif()
  add_definitions(-D_SCL_SECURE_NO_WARNINGS -D_CRT_SECURE_NO_WARNINGS)
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /MP /W4 /wd4100 /wd4127 /wd4324 /wd4456 /wd4457 /wd4458 /wd4505 /wd4702")
elseif (CLANG OR GCC)
  if (GCC)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fstrong-eval-order=some")
  endif()
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-omit-frame-pointer")
  if (APPLE)
    #use "-Wl,-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/export_list" for exported symbols
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fvisibility=hidden -Wl,-dead_strip,-x,-S")
    set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} -fvisibility=hidden -Wl,-dead_strip,-x,-S")
    # Generate dSYM bundles for proper stack traces with libbacktrace (for Ninja/Make generators)
    if(NOT DSYMUTIL_LINK_CONFIGURED AND NOT CMAKE_GENERATOR MATCHES "Xcode" AND CMAKE_BUILD_TYPE MATCHES "Debug|RelWithDebInfo")
      set(DSYMUTIL_LINK_CONFIGURED TRUE CACHE INTERNAL "dSYM generation configured in linker")
      set(CMAKE_C_LINK_EXECUTABLE "${CMAKE_C_LINK_EXECUTABLE} && dsymutil <TARGET>")
      set(CMAKE_CXX_LINK_EXECUTABLE "${CMAKE_CXX_LINK_EXECUTABLE} && dsymutil <TARGET>")
    endif()
  else()
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -ffunction-sections -fdata-sections")
    if (NOT USE_EMSCRIPTEN)
      set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--gc-sections")
      if (NOT MINGW)
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--exclude-libs,ALL")
      endif()
    endif()
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections")
    # Instrumented builds keep the runtime symbols of their static runtimes visible (guided conformance fuzzing
    # loads instrumented libraries into the fuzzer, which must provide them).
    if (NOT TOS_USE_ASAN AND NOT TOS_USE_TSAN AND NOT TOS_USE_COVERAGE AND NOT MEMPROF AND NOT CONFORMANCE_FUZZ_GUIDED)
      if (NOT USE_EMSCRIPTEN)
        if (NOT MINGW)
          set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--exclude-libs,ALL")
        endif()
      endif()
    endif()
  endif()
endif()

if (WIN32)
  add_definitions(-DNTDDI_VERSION=0x06020000 -DWINVER=0x0602 -D_WIN32_WINNT=0x0602 -DNOMINMAX -DUNICODE -D_UNICODE)
endif()
if (CYGWIN)
  add_definitions(-D_DEFAULT_SOURCE=1 -DFD_SETSIZE=4096)
endif()

if (NOT ANDROID) # _FILE_OFFSET_BITS is broken in ndk r15 and r15b and doesn't work prior to Android 7.0
  add_definitions(-D_FILE_OFFSET_BITS=64)
endif()

if (TOS_INSERT_GDB_HOOKS)
  add_compile_definitions(-DTOS_INSERT_GDB_HOOKS=1)
endif()

set(INTERNAL_COMPILE "0")
#BEGIN internal
  add_definitions(-D_INTERNAL_COMPILE=1)
  set(INTERNAL_COMPILE "1")
#END internal

set(TOSLIB_COMPILE "0")
#BEGIN toslib
  add_definitions(-D_TOSLIB_COMPILE=1)
  set(TOSLIB_COMPILE "1")
#END toslib

if (MSVC)
  add_compile_options(/experimental:external /external:anglebrackets /external:W0)
endif()

if (GCC OR CLANG)
  # clang-cl reads -Wall as /Wall, which is -Weverything; the /W4 set above for
  # MSVC-style compilers is clang's -Wall -Wextra there.
  if (NOT MSVC)
    add_compile_options(-Wall)
    add_compile_options(-Wextra)
  endif()

  add_compile_options(-Wpointer-arith)
  add_compile_options(-Wcast-qual)
  add_compile_options(-Wsign-compare)
  add_compile_options(-Wpointer-arith)
  add_compile_options(-Wvla)
  add_compile_options(-Wnon-virtual-dtor)
  add_compile_options(-Wconversion)

  # TODO: Either justify all of these or remove.
  add_compile_options(-Wno-tautological-compare)
  add_compile_options(-Wno-unused-parameter)
  add_compile_options(-Wno-sign-conversion)
  add_compile_options(-Wno-unused-private-field)
  add_compile_options(-Wno-redundant-move)

  if (GCC)
    add_compile_options(-Wimplicit-fallthrough=2)
    add_compile_options(-Wduplicated-branches)
    add_compile_options(-Wduplicated-cond)
    add_compile_options(-Walloc-zero)
    add_compile_options(-Wlogical-op)
  endif()
endif()

if (GCC OR CLANG)
  if (CMAKE_BUILD_TYPE MATCHES "RelWithDebInfo")
    # For historical reasons, CMake falls back to -O2 optimization level when CMAKE_BUILD_TYPE is
    # set to RelWithDebInfo.
    add_compile_options(-O3)
  endif()
endif()

if (TOS_USE_COVERAGE)
  add_cxx_compiler_flag("-fprofile-arcs")
  add_cxx_compiler_flag("-ftest-coverage")
  add_cxx_compiler_flag("--coverage")
  add_cxx_compiler_flag("-O0")
  add_cxx_compiler_flag("-g")
  add_cxx_compiler_flag("-fno-inline")
  add_cxx_compiler_flag("-fno-inline-small-functions")
  add_cxx_compiler_flag("-fno-default-inline")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fprofile-arcs -ftest-coverage --coverage")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fprofile-arcs -ftest-coverage --coverage")
endif()
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread")
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address")
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=undefined")
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=leak")
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -finstrument-functions")

#Compilation database
set(CMAKE_EXPORT_COMPILE_COMMANDS 1)

if (NOT OPENSSL_FOUND)
  find_package(OpenSSL REQUIRED)
endif()

function(target_link_libraries_system target)
  set(libs ${ARGN})
  foreach(lib ${libs})
    get_target_property(lib_include_dirs ${lib} INTERFACE_INCLUDE_DIRECTORIES)
    target_include_directories(${target} SYSTEM PUBLIC ${lib_include_dirs})
    target_link_libraries(${target} PUBLIC ${lib})
  endforeach(lib)
endfunction(target_link_libraries_system)

add_custom_target(all-tests)

function(tos_test TEST_NAME)
  add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME} ${ARGN})
  add_dependencies(all-tests ${TEST_NAME})
endfunction()

enable_testing()

set(TDUTILS_MIME_TYPE OFF CACHE BOOL "Generate mime type conversion")
add_subdirectory(tdutils)
if (TARGET lz4 AND TARGET tdutils)
  add_dependencies(tdutils lz4)
endif()
add_subdirectory(memprof)
add_subdirectory(metrics)
add_subdirectory(tdactor)
add_subdirectory(tdnet)
if (TOS_USE_ROCKSDB)
  option(TDDB_USE_ROCKSDB "Use rockdb" ON)
endif()
add_subdirectory(tddb)
add_subdirectory(tdtl)
add_subdirectory(tl)
add_subdirectory(terminal)
add_subdirectory(keys)
add_subdirectory(tl-utils)
add_subdirectory(adnl)
add_subdirectory(crypto)
add_subdirectory(lite-client)
add_subdirectory(emulator)
add_subdirectory(tol)

#BEGIN toslib
add_subdirectory(toslib)
#END toslib

# Temporary (?) move those two targets in TOSLIB targets
add_subdirectory(common)
add_subdirectory(http)

#BEGIN internal
if (NOT TOS_ONLY_TOSLIB)
add_subdirectory(tdfec)
add_subdirectory(keyring)
add_subdirectory(fec)
add_subdirectory(rldp2)
add_subdirectory(dht)
add_subdirectory(overlay)
add_subdirectory(validator)
if (NOT USE_EMSCRIPTEN AND NOT EMSCRIPTEN)
  add_subdirectory(blockchain-explorer)
endif()
add_subdirectory(storage)
add_subdirectory(validator-engine)
add_subdirectory(services)
add_subdirectory(validator-engine-console)
add_subdirectory(create-hardfork)
add_subdirectory(dht-server)
add_subdirectory(utils)
add_subdirectory(rldp-http-proxy)
endif()
#END internal

if (USE_QUIC)
  add_subdirectory(quic)
endif ()

if (NOT CMAKE_CROSSCOMPILING)
  if (TDUTILS_MIME_TYPE)
    set(TDMIME_AUTO tdmime_auto)
  endif()
  add_custom_target(prepare_cross_compiling DEPENDS tl_generate_common tlb_generate_block gen_fif ${TDMIME_AUTO})
endif()

#TESTS
add_executable(test-ed25519 test/test-td-main.cpp ${ED25519_TEST_SOURCE})
target_link_libraries(test-ed25519 PRIVATE tos_crypto keys)

add_executable(test-vm test/test-td-main.cpp ${TOSVM_TEST_SOURCE})
target_link_libraries(test-vm PRIVATE tos_crypto fift-lib)

add_executable(test-external-credit test/test-td-main.cpp crypto/test/test-external-credit.cpp)
target_link_libraries(test-external-credit PRIVATE smc-envelope fift-lib)

add_executable(test-smartcont test/test-td-main.cpp ${SMARTCONT_TEST_SOURCE})
target_link_libraries(test-smartcont PRIVATE smc-envelope fift-lib tos_db tos_pq_consensus_signer tos_pq_consensus)
target_compile_definitions(test-smartcont PRIVATE TOS_CRYPTO_BUILD_DIR="${CMAKE_CURRENT_BINARY_DIR}/crypto")
add_dependencies(test-smartcont create-state)

add_executable(test-bigint ${BIGINT_TEST_SOURCE})
target_link_libraries(test-bigint PRIVATE tos_crypto)

if (WINGETOPT_FOUND)
  target_link_libraries_system(test-bigint wingetopt)
endif()

add_executable(test-cells test/test-td-main.cpp ${CELLS_TEST_SOURCE})
target_link_libraries(test-cells PRIVATE tos_crypto)


add_executable(test-fift test/test-td-main.cpp ${FIFT_TEST_SOURCE})
target_link_libraries(test-fift PRIVATE fift-lib)

add_executable(test-tdutils test/test-td-main.cpp ${TDUTILS_TEST_SOURCE})
target_link_libraries(test-tdutils PRIVATE tdutils ${CMAKE_THREAD_LIBS_INIT} memprof ${JEMALLOC_LIBRARIES})

add_executable(test-tdactor test/test-td-main.cpp ${TDACTOR_TEST_SOURCE})
target_link_libraries(test-tdactor PRIVATE tdactor ${CMAKE_THREAD_LIBS_INIT})

add_executable(test-net test/test-td-main.cpp ${NET_TEST_SOURCE})
target_link_libraries(test-net PRIVATE tdnet tdutils ${CMAKE_THREAD_LIBS_INIT})

#BEGIN toslib
add_executable(test-toslib ${TOSLIB_ONLINE_TEST_SOURCE})
target_link_libraries(test-toslib tdactor adnllite tl_api tos_crypto tl_toslib_api toslib)

add_executable(test-toslib-offline test/test-td-main.cpp ${TOSLIB_OFFLINE_TEST_SOURCE})
target_link_libraries(test-toslib-offline tdactor adnllite tl_api tos_crypto fift-lib tl_toslib_api toslib)

if (NOT CMAKE_CROSSCOMPILING)
  add_dependencies(test-toslib-offline gen_fif)
endif()
#END toslib

#BEGIN internal
if (NOT TOS_ONLY_TOSLIB)
add_executable(test-db test/test-td-main.cpp ${TOSDB_TEST_SOURCE})
target_link_libraries(test-db PRIVATE tos_db memprof tdfec)

add_executable(test-storage test/test-td-main.cpp ${STORAGE_TEST_SOURCE})
target_link_libraries(test-storage PRIVATE storage tos_db memprof tl_api tl-utils fec rldp2)

add_executable(test-rocksdb test/test-rocksdb.cpp)
target_link_libraries(test-rocksdb PRIVATE memprof tddb tdutils)

add_executable(test-wallet-index test/test-td-main.cpp test/test-wallet-index.cpp test/test-wallet-index-snapshot.cpp
  test/test-wallet-index-lineage.cpp validator-engine/wallet-index.cpp validator-engine/wallet-index-lineage.cpp
  validator-engine/wallet-index-writer.cpp validator-engine/wallet-index-snapshot.cpp
  validator/wc0-block-hook.cpp services/index-progress.cpp)
target_link_libraries(test-wallet-index PRIVATE smc-envelope tos_crypto tddb memprof tdutils)

add_executable(test-tddb test/test-td-main.cpp ${TDDB_TEST_SOURCE})
target_link_libraries(test-tddb PRIVATE tdutils tddb ${CMAKE_THREAD_LIBS_INIT} memprof)

add_executable(test-fec test/test-td-main.cpp ${FEC_TEST_SOURCE})
target_link_libraries(test-fec PRIVATE tdfec tdutils ${CMAKE_THREAD_LIBS_INIT})
if (USE_LIBRAPTORQ)
  target_link_libraries(test-fec PRIVATE third_party_fec)
  target_compile_definitions(test-fec PRIVATE "USE_LIBRAPTORQ=1")
endif()

add_executable(test-hello-world test/test-hello-world.cpp )
target_link_libraries(test-hello-world tl_api tos_crypto)

add_executable(test-adnl test/test-adnl.cpp)
target_link_libraries(test-adnl adnl adnltest dht tl_api)
add_executable(test-adnl-peer-pair-cap test/test-adnl-peer-pair-cap.cpp)
target_link_libraries(test-adnl-peer-pair-cap adnl adnltest dht tl_api)
add_executable(test-adnl-peer-pair-hardening test/test-td-main.cpp test/test-adnl-peer-pair-hardening.cpp)
target_link_libraries(test-adnl-peer-pair-hardening adnl adnltest dht keyring tl_api tdutils)
add_executable(test-adnl-network-manager test/test-td-main.cpp test/test-adnl-network-manager.cpp)
target_link_libraries(test-adnl-network-manager adnl dht tl_api tdutils)
add_executable(test-dht test/test-dht.cpp)
target_link_libraries(test-dht adnl adnltest dht tl_api)
add_executable(test-rldp2 test/test-rldp2.cpp)
target_link_libraries(test-rldp2 adnl adnltest dht rldp2 tl_api)

add_executable(test-rldp2-connection-cap test/test-rldp2-connection-cap.cpp)
target_link_libraries(test-rldp2-connection-cap adnl adnltest dht rldp2 tl_api)

add_executable(test-rldp2-query-eviction test/test-rldp2-query-eviction.cpp)
target_link_libraries(test-rldp2-query-eviction adnl adnltest dht rldp2 tl_api)
add_executable(test-rldp-http-proxy-routing test/test-td-main.cpp test/test-rldp-http-proxy-routing.cpp)
target_link_libraries(test-rldp-http-proxy-routing PRIVATE tdutils)
target_include_directories(test-rldp-http-proxy-routing PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_executable(bench-rldp test/net/bench-rldp.cpp)
target_link_libraries(bench-rldp adnl dht rldp2 tl_api quic ${JEMALLOC_LIBRARIES})
add_executable(bench-adnl-quic-message test/net/bench-adnl-quic-message.cpp)
target_link_libraries(bench-adnl-quic-message adnl dht tl_api quic ${JEMALLOC_LIBRARIES})
add_executable(test-quic-sender test/net/test-quic-sender.cpp)
target_link_libraries(test-quic-sender adnl dht tl_api quic)
add_executable(test-transport-isolation test/test-td-main.cpp test/test-transport-isolation.cpp)
target_link_libraries(test-transport-isolation transport-isolation keyring tl_api)
add_executable(test-quic-endpoints test/test-td-main.cpp test/test-quic-endpoints.cpp)
target_link_libraries(test-quic-endpoints quic dht adnl tl_api)
add_executable(test-quorum test/test-quorum.cpp)
target_link_libraries(test-quorum tos_block tdutils)
add_executable(test-quorum-portable test/test-quorum.cpp)
target_compile_definitions(test-quorum-portable PRIVATE TOS_QUORUM_FORCE_PORTABLE=1)
target_link_libraries(test-quorum-portable tos_block tdutils)
add_test(NAME test-quorum-portable COMMAND test-quorum-portable)
add_test(
  NAME test-quorum-static-grep
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-quorum-static.sh
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(test-quorum-static-grep PROPERTIES LABELS "source-guard")

add_executable(test-overlay test/test-overlay.cpp)
target_link_libraries(test-overlay overlay tdutils tdactor adnl adnltest tl_api dht )
add_executable(test-overlay-content-metrics test/test-td-main.cpp test/test-overlay-content-metrics.cpp)
target_link_libraries(test-overlay-content-metrics PRIVATE metrics-core tl_api tl_lite_api tl-utils tl-lite-utils tdutils)

add_executable(test-overlay-plumtree-stats test/test-td-main.cpp test/test-overlay-plumtree-stats.cpp)
target_link_libraries(test-overlay-plumtree-stats PRIVATE overlay tdutils tdactor adnl tl_api dht fec)
add_executable(test-overlay-peer-cleanup test/test-td-main.cpp test/test-overlay-peer-cleanup.cpp)
target_link_libraries(test-overlay-peer-cleanup PRIVATE overlay tdutils tdactor adnl tl_api dht fec)
add_executable(test-overlay-broadcast-capacity test/test-td-main.cpp test/test-overlay-broadcast-capacity.cpp)
target_link_libraries(test-overlay-broadcast-capacity PRIVATE overlay tdutils tdactor adnl tl_api dht fec)
add_executable(test-overlay-plumtree-repair test/test-td-main.cpp test/test-overlay-plumtree-repair.cpp
  test/plumtree/scheduler.cpp test/plumtree/transport.cpp)
target_link_libraries(test-overlay-plumtree-repair PRIVATE overlay tdutils tdactor adnl adnltest tl_api dht fec)

add_executable(test-overlay-returning-peers test/test-td-main.cpp test/test-overlay-returning-peers.cpp
  test/plumtree/scheduler.cpp test/plumtree/transport.cpp)
target_link_libraries(test-overlay-returning-peers PRIVATE overlay tdutils tdactor adnl adnltest tl_api dht fec)

add_executable(test-overlay-plumtree-policy test/test-td-main.cpp test/test-overlay-plumtree-policy.cpp
  test/plumtree/transport.cpp test/plumtree/scheduler.cpp)
target_link_libraries(test-overlay-plumtree-policy PRIVATE overlay tdutils tdactor adnl adnltest tl_api dht fec)
add_executable(test-overlay-twostep-relays test/test-td-main.cpp test/test-overlay-twostep-relays.cpp
  test/plumtree/transport.cpp test/plumtree/scheduler.cpp test/plumtree/util.cpp)
target_link_libraries(test-overlay-twostep-relays PRIVATE overlay tdutils tdactor adnl adnltest tl_api dht fec)
# The overlay's dedicated entry for simple broadcasts: production overlay
# actors over a simulated transport, no sockets.
add_executable(test-overlay-simple-broadcast-entry test/test-td-main.cpp test/test-overlay-simple-broadcast-entry.cpp
  test/plumtree/transport.cpp test/plumtree/scheduler.cpp test/plumtree/util.cpp)
target_link_libraries(test-overlay-simple-broadcast-entry PRIVATE overlay tdutils tdactor adnl adnltest tl_api dht fec)
add_executable(test-current-validator-adnl-ids test/test-td-main.cpp test/test-current-validator-adnl-ids.cpp)
target_link_libraries(test-current-validator-adnl-ids PRIVATE tos_block tos_crypto tdutils)
add_executable(plumtree-graph-sim
  test/plumtree/plumtree-graph-sim.cpp
  test/plumtree/graph.cpp
  test/plumtree/scheduler.cpp
  test/plumtree/transport.cpp
  test/plumtree/util.cpp
)
target_link_libraries(plumtree-graph-sim overlay tdutils tdactor adnl adnltest tl_api dht )
add_test(NAME plumtree-graph-sim-smoke COMMAND plumtree-graph-sim --smoke)
add_test(NAME plumtree-graph-sim-simple-smoke COMMAND plumtree-graph-sim --smoke --broadcast-mode simple)
add_test(NAME plumtree-graph-sim-loss
  COMMAND plumtree-graph-sim --smoke --packet-loss 0.10 --broadcast-count 5 --seed 17)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
# A broadcast of one part can miss a node when messages are lost, so this one counts over many seeds. The share is
# 2.9 percent; 300 seeds vary by 0.15 around it.
add_test(NAME plumtree-graph-sim-simple-loss
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/plumtree/loss-rate.py
          --seeds 300 --due-per-run 60 --max-missed-percent 3.9 $<TARGET_FILE:plumtree-graph-sim>
          --smoke --broadcast-mode simple --packet-loss 0.08 --broadcast-count 5)
add_test(NAME plumtree-graph-sim-partition-recovery
  COMMAND plumtree-graph-sim --smoke --isolate-node 11 --isolate-broadcasts 2 --broadcast-count 3 --seed 23)
add_test(NAME plumtree-graph-sim-selective-forwarding
  COMMAND plumtree-graph-sim --smoke --drop-outbound-node 4 --broadcast-count 5 --seed 29)
add_test(NAME plumtree-graph-sim-rotating-outage
  COMMAND plumtree-graph-sim --smoke --isolate-node 4 --isolate-broadcasts 4
          --rotate-isolated-node --broadcast-count 5 --seed 31)
add_test(NAME plumtree-graph-sim-simple-selective-forwarding
  COMMAND plumtree-graph-sim --smoke --broadcast-mode simple --drop-outbound-node 4
          --broadcast-count 5 --seed 37)
add_test(NAME plumtree-graph-sim-simple-rotating-outage
  COMMAND plumtree-graph-sim --smoke --broadcast-mode simple --isolate-node 4
          --isolate-broadcasts 4 --rotate-isolated-node --broadcast-count 5 --seed 41)
add_test(NAME plumtree-graph-sim-fec-stress
  COMMAND plumtree-graph-sim --smoke --payload-bytes 262144 --jitter 0.5
          --bandwidth-mb 1 --broadcast-count 20 --seed 43)
add_test(NAME plumtree-graph-sim-simple-stress
  COMMAND plumtree-graph-sim --smoke --broadcast-mode simple --payload-bytes 262144
          --jitter 0.5 --bandwidth-mb 1 --broadcast-count 20 --seed 47)
add_dependencies(all-tests plumtree-graph-sim)
add_executable(test-tos-collator test/test-tos-collator.cpp)
target_link_libraries(test-tos-collator overlay tdutils tdactor adnl tl_api dht
  validator-disk tos_validator validator-disk )

add_executable(test-ext-message-expiry test/test-td-main.cpp test/test-ext-message-expiry.cpp)
target_link_libraries(test-ext-message-expiry PRIVATE tos_validator validator-common tos_crypto common tdactor tdutils)

add_executable(test-ext-message-pool test/test-td-main.cpp test/test-ext-message-pool.cpp)
target_link_libraries(test-ext-message-pool PRIVATE tos_validator validator-common tos_crypto common tdactor tdutils)

add_executable(test-ext-message-manager test/test-td-main.cpp test/test-ext-message-manager.cpp)
target_link_libraries(test-ext-message-manager PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-ext-message-manager PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_executable(test-candidate-broadcast-guard test/test-td-main.cpp test/test-candidate-broadcast-guard.cpp)
target_link_libraries(test-candidate-broadcast-guard PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-candidate-broadcast-guard PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# getMasterchainInfoExt mode 1 answers from the shard client state, not the advertised head.
add_executable(test-liteserver-shard-client-state test/test-td-main.cpp test/test-liteserver-shard-client-state.cpp)
target_link_libraries(test-liteserver-shard-client-state PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-liteserver-shard-client-state PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_executable(test-ext-message-generated-checker test/test-td-main.cpp test/test-ext-message-generated-checker.cpp)
target_link_libraries(test-ext-message-generated-checker PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-ext-message-generated-checker PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
add_dependencies(test-ext-message-generated-checker create-state func fift)
add_dependencies(all-tests test-ext-message-generated-checker)
add_test(NAME test-ext-message-generated-checker
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-ext-message-generated.py
          --build-dir ${CMAKE_CURRENT_BINARY_DIR}
          --output-dir ${CMAKE_CURRENT_BINARY_DIR}/Testing/generated-admission)

add_executable(test-ext-message-ingress test/test-td-main.cpp test/test-ext-message-ingress.cpp)
target_link_libraries(test-ext-message-ingress PRIVATE tos_external_message_parser)

add_executable(test-ext-message-ingress-fixtures test/test-ext-message-ingress-fixtures.cpp)
target_link_libraries(test-ext-message-ingress-fixtures PRIVATE tos_external_message_parser)

add_executable(test-ext-message-admission-budget test/test-td-main.cpp test/test-ext-message-admission-budget.cpp)
target_link_libraries(test-ext-message-admission-budget PRIVATE tos_crypto tdutils tdactor)

add_executable(test-msg-envelope test/test-td-main.cpp test/test-msg-envelope.cpp)
target_link_libraries(test-msg-envelope PRIVATE tos_crypto)

add_executable(test-rate-limiter test/test-td-main.cpp test/test-rate-limiter.cpp)
target_link_libraries(test-rate-limiter PRIVATE tdutils)

add_executable(test-full-node-shard-admission test/test-td-main.cpp test/test-full-node-shard-admission.cpp)
target_link_libraries(test-full-node-shard-admission PRIVATE tl_api tl-utils keys tos_crypto tdutils)
target_include_directories(test-full-node-shard-admission PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_include_directories(test-rate-limiter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test-config-transition test/test-td-main.cpp test/test-config-transition.cpp)
target_link_libraries(test-config-transition PRIVATE tos_block tos_crypto tdutils)

# Runs the compiled registry contract, so it needs the generated code.
add_executable(test-registry-snapshot test/test-td-main.cpp test/test-registry-snapshot.cpp)
target_include_directories(test-registry-snapshot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_BINARY_DIR}/crypto)
target_link_libraries(test-registry-snapshot PRIVATE validator-registry quic adnl smc-envelope tos_block tos_crypto tdactor tdutils)
add_dependencies(test-registry-snapshot gen_fif)

add_executable(test-isolation-policy test/test-td-main.cpp test/test-isolation-policy.cpp)
target_include_directories(test-isolation-policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-isolation-policy PRIVATE validator-isolation-policy tos_block tos_crypto tdactor tdutils)

add_executable(test-consensus-db-path test/test-td-main.cpp test/test-consensus-db-path.cpp)
target_include_directories(test-consensus-db-path PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-consensus-db-path PRIVATE tos_crypto_core tdutils)

add_executable(test-liteserver-cache test/test-td-main.cpp test/test-liteserver-cache.cpp)
target_include_directories(test-liteserver-cache PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_SOURCE_DIR}/validator)
target_link_libraries(test-liteserver-cache PRIVATE tos_crypto_core tdactor tdutils)

add_executable(test-validator-cleanup test/test-td-main.cpp test/test-validator-cleanup.cpp)
target_include_directories(test-validator-cleanup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-validator-cleanup PRIVATE tos_crypto_core tdutils)

add_executable(test-validator-cleanup-statedb test/test-td-main.cpp test/test-validator-cleanup-statedb.cpp)
target_include_directories(test-validator-cleanup-statedb PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-validator-cleanup-statedb PRIVATE tos_crypto_core tddb tdutils)

add_executable(test-validator-cleanup-worker test/test-validator-cleanup-worker.cpp)
target_include_directories(test-validator-cleanup-worker PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-validator-cleanup-worker PRIVATE tos_crypto_core tddb tdactor tdutils)

add_executable(inject-validator-cleanup-record test/inject-validator-cleanup-record.cpp)
target_include_directories(inject-validator-cleanup-record PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(inject-validator-cleanup-record PRIVATE tos_crypto_core tddb tdutils)

add_executable(test-node-consensus-membership test/test-node-consensus-membership.cpp)
target_include_directories(test-node-consensus-membership PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-node-consensus-membership PRIVATE tos_block keys tos_crypto tos_crypto_core tl_api tdutils tdactor
                      tos_pq_consensus_signer tos_pq_consensus)

add_executable(test-pq-consensus-key-rotation test/test-pq-consensus-key-rotation.cpp)
target_include_directories(test-pq-consensus-key-rotation PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-pq-consensus-key-rotation PRIVATE tos_block keys tos_crypto tos_crypto_core tl_api tdutils tdactor
                      tos_pq_consensus_signer_test_clock tos_pq_consensus tos_mldsa44)

add_executable(test-validator-transport-authority test/pq-native/validator-transport-authority-test.cpp)
target_include_directories(test-validator-transport-authority PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-validator-transport-authority PRIVATE overlay tos_block tos_crypto keys tdutils tdactor adnl
                      tl_api dht)

add_executable(test-custom-overlay-relay-dedup test/pq-native/custom-overlay-relay-dedup-test.cpp)
target_include_directories(test-custom-overlay-relay-dedup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-custom-overlay-relay-dedup PRIVATE tos_block tos_crypto tl_api tl_lite_api tdutils)

add_executable(test-candidate-data-cache test/validator/candidate-data-cache-test.cpp)
target_include_directories(test-candidate-data-cache PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-candidate-data-cache PRIVATE tdutils)

add_executable(test-shard-block-confirmations test/validator/shard-block-confirmations-test.cpp)
target_include_directories(test-shard-block-confirmations PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-shard-block-confirmations PRIVATE overlay tos_block tos_crypto keys tdutils tdactor adnl
                      tl_api dht)

add_executable(test-pending-finality-cache test/pq-native/pending-finality-cache-test.cpp)
target_include_directories(test-pending-finality-cache PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-pending-finality-cache PRIVATE validator full-node tos_block tos_crypto tos_mldsa44 tos_pq_consensus_signer
                      tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-pending-finality-cache PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_executable(test-c04-real-state-proof test/pq-native/c04-real-state-proof-test.cpp)
target_include_directories(test-c04-real-state-proof PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-c04-real-state-proof PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-c04-real-state-proof PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_executable(test-n5-manager-db-fixture test/pq-native/n5-manager-db-fixture-test.cpp)
target_include_directories(test-n5-manager-db-fixture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-n5-manager-db-fixture PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common)
target_compile_definitions(test-n5-manager-db-fixture PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

add_executable(test-pq-launch-cap test/pq-native/pq-launch-cap-test.cpp)
target_link_libraries(test-pq-launch-cap PRIVATE tos_block)

add_executable(z01-config-proof-check test/pq-native/z01-config-proof-check.cpp)
target_link_libraries(z01-config-proof-check PRIVATE tos_block)

add_executable(z01-chain-proof-check test/pq-native/z01-chain-proof-check.cpp)
target_include_directories(z01-chain-proof-check PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(z01-chain-proof-check PRIVATE tos_block lite-client-common)

add_executable(test-measurement-contract test/test-td-main.cpp test/pq-native/measurement-contract-test.cpp)
target_include_directories(test-measurement-contract PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-measurement-contract PRIVATE full-node validator-measurement tos_block tos_crypto
                      tos_pq_consensus tl_api tl_lite_api tdutils)

# The benchmark records the process's sched_getaffinity CPU mask, which only Linux
# provides. Its source is pinned byte-for-byte to the measured result, so it is
# registered only where that measurement is meaningful.
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(n6-microbench test/pq-native/n6-microbench.cpp)
  target_include_directories(n6-microbench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
  target_link_libraries(n6-microbench PRIVATE validator tos_block tos_crypto tos_pq_consensus_signer tos_pq_consensus
                        tl_api tl_lite_api tl-lite-utils tdutils tdactor)
  target_compile_definitions(n6-microbench PRIVATE
    N6_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
    N6_COMPILER="${CMAKE_CXX_COMPILER_ID}-${CMAKE_CXX_COMPILER_VERSION}")
endif()

add_executable(n6-microbench-smoke test/pq-native/n6-microbench-smoke.cpp)
target_include_directories(n6-microbench-smoke PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(n6-microbench-smoke PRIVATE validator tos_block tos_crypto tos_pq_consensus_signer
                      tos_pq_consensus tl_api tl_lite_api tl-lite-utils tdutils tdactor)

add_executable(test-pq-lite-forward-proof test/pq-native/pq-lite-forward-proof-test.cpp)
target_include_directories(test-pq-lite-forward-proof PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-pq-lite-forward-proof PRIVATE json-rpc-explorer lite-client-common tos_block tos_pq_consensus_signer
                      tos_pq_consensus tos_crypto tl_api tl_lite_api tl-lite-utils tdutils tdactor adnl keys dht)

add_executable(test-proof-verify test/pq-native/proof-verify-test.cpp)
target_include_directories(test-proof-verify PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-proof-verify PRIVATE proof-verify-core tos_pq_consensus_signer tos_pq_consensus
                      tos_crypto)

# Writes signed, provable material for a current-code nominator pool; the
# proven pool snapshot tests in the contracts crate re-verify it.
add_executable(test-proven-pool-fixture test/proven-snapshot/pool-snapshot-fixture.cpp)
target_include_directories(test-proven-pool-fixture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-proven-pool-fixture PRIVATE proof-verify-core tos_pq_consensus_signer tos_pq_consensus
                      tos_crypto)

add_executable(test-adnl-ext-query-closure test/pq-native/adnl-ext-query-closure-test.cpp)
target_include_directories(test-adnl-ext-query-closure PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-query-closure PRIVATE adnl dht keyring keys tl_api tl_lite_api tl-lite-utils
                      tdutils tdactor)

add_executable(test-quic-admission test/test-td-main.cpp test/test-quic-admission.cpp)
target_include_directories(test-quic-admission PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-quic-admission PRIVATE adnl tl_api tdutils)

add_executable(test-adnl-ext-client-identity test/test-adnl-ext-client-identity.cpp)
target_include_directories(test-adnl-ext-client-identity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-client-identity PRIVATE adnl dht keyring keys tl_api tl_lite_api tl-lite-utils
                      tdutils tdactor)

add_executable(test-full-node-master-admission test/test-full-node-master-admission.cpp)
target_include_directories(test-full-node-master-admission PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-full-node-master-admission PRIVATE full-node tos_block adnl dht keyring keys tl_api
                      tl-utils tdutils tdactor)

add_executable(test-adnl-ext-query-refusal test/pq-native/adnl-ext-query-refusal-test.cpp)
target_include_directories(test-adnl-ext-query-refusal PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-query-refusal PRIVATE adnl dht keyring keys tl_api tl_lite_api tl-lite-utils
                      tdutils tdactor)

add_executable(test-adnl-ext-output-backpressure test/pq-native/adnl-ext-output-backpressure-test.cpp)
target_include_directories(test-adnl-ext-output-backpressure PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-output-backpressure PRIVATE adnl tl_api tdutils tdactor)

add_executable(test-adnl-ext-refusal-close test/pq-native/adnl-ext-refusal-close-test.cpp)
target_include_directories(test-adnl-ext-refusal-close PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-refusal-close PRIVATE adnl dht keyring keys tl_api tdutils tdactor)

add_executable(test-adnl-ext-input-budget test/pq-native/adnl-ext-input-budget-test.cpp)
target_include_directories(test-adnl-ext-input-budget PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-adnl-ext-input-budget PRIVATE adnl dht keyring keys tl_api tdutils tdactor)

# Production block application never calls the retired index embedding seam.
add_executable(test-wallet-index-apply test/test-td-main.cpp test/validator/wallet-index-apply-test.cpp
  validator/wc0-block-hook.cpp)
target_include_directories(test-wallet-index-apply PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-wallet-index-apply PRIVATE validator-disk validator-common validator-db
                      tos_validator smc-envelope tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht)

# The standalone wallet index's source pipeline and replay loop over a fixture source.
add_executable(test-wallet-index-source test/test-td-main.cpp test/test-wallet-index-source.cpp
  test/test-wallet-index-verify.cpp
  services/index-source.cpp services/index-reader.cpp services/index-prefetch.cpp services/index-progress.cpp
  services/index-verify.cpp)
target_include_directories(test-wallet-index-source PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_SOURCE_DIR}/test)
target_link_libraries(test-wallet-index-source PRIVATE tos-service-common validator-disk validator-common validator-db
                      tos_validator smc-envelope tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht)

# An empty, initialized node database for the wallet-index serving-gate test.
add_executable(wallet-index-source-fixture test/wallet-index-source-fixture.cpp)
target_include_directories(wallet-index-source-fixture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(wallet-index-source-fixture PRIVATE validator-disk validator-common validator-db tos_validator
                      tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht)

add_executable(test-control-getter-transport test/validator/control-getter-transport-test.cpp)
target_include_directories(test-control-getter-transport PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_BINARY_DIR}/crypto)
target_link_libraries(test-control-getter-transport PRIVATE control-getter fift-lib adnl keyring dht tl_lite_api tl-lite-utils)
add_dependencies(test-control-getter-transport gen_fif)

add_executable(test-control-getter-query test/validator/control-getter-query-test.cpp)
target_include_directories(test-control-getter-query PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_BINARY_DIR}/crypto)
target_link_libraries(test-control-getter-query PRIVATE control-getter fift-lib)
add_dependencies(test-control-getter-query gen_fif)

add_executable(test-control-getter test/validator/control-getter-test.cpp)
target_include_directories(test-control-getter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-control-getter PRIVATE control-getter fift-lib tdactor)

add_executable(test-control-getter-budget test/validator/control-getter-budget-test.cpp)
target_include_directories(test-control-getter-budget PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-control-getter-budget PRIVATE control-getter fift-lib)

foreach(core_target test-control-getter test-control-getter-budget)
  target_include_directories(${core_target} PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/crypto)
  add_dependencies(${core_target} gen_fif)
endforeach()

add_executable(test-get-method-context test/validator/getter-context-test.cpp)
target_include_directories(test-get-method-context PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-get-method-context PRIVATE validator-disk validator-common validator-db
                      tos_validator smc-envelope proof-verify-engine tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht fift-lib)

# Lite-client server selection for queries pinned to a masterchain seqno.
add_executable(test-lite-query-routing test/test-lite-query-routing.cpp)
target_include_directories(test-lite-query-routing PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-lite-query-routing PRIVATE lite-client-common keys tdutils)
add_dependencies(all-tests test-lite-query-routing)
add_test(NAME lite-query-routing COMMAND test-lite-query-routing)

# Lite-server proofs carry every block header cell the lite client checks.
add_executable(test-lite-proof-content test/validator/lite-proof-content-test.cpp)
target_include_directories(test-lite-proof-content PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-lite-proof-content PRIVATE validator-disk validator-common validator-db
                      tos_validator tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht)
add_dependencies(all-tests test-lite-proof-content)
add_test(NAME lite-proof-content
  COMMAND test-lite-proof-content ${CMAKE_CURRENT_SOURCE_DIR}/test/rel02/corpus/blocks)

# Measurement tool: legacy hook settings must have no effect on apply latency.
add_executable(test-apply-block-readback-latency test/validator/apply-block-readback-latency.cpp
  validator/wc0-block-hook.cpp validator-engine/wallet-index.cpp validator-engine/wallet-index-writer.cpp)
target_include_directories(test-apply-block-readback-latency PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-apply-block-readback-latency PRIVATE validator-disk validator-common validator-db
                      tos_validator smc-envelope tos_db tos_crypto tddb tdutils tdactor adnl overlay tl_api dht)

add_executable(test-node-store-fixture test/test-node-store-fixture.cpp)
target_include_directories(test-node-store-fixture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-node-store-fixture PRIVATE validator-db tos_db tos_crypto tdutils tdactor adnl overlay tl_api dht)

add_executable(test-validator-cleanup-integration test/test-validator-cleanup-integration.cpp)
target_include_directories(test-validator-cleanup-integration PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-validator-cleanup-integration PRIVATE tos_validator validator-common validator-db full-node
                      tos_db tos_crypto tdutils tdactor adnl overlay tl_api dht)

# Startup archive catch-up of a stale validator: the pure policy, the bounded
# archive import attempt, the mode driver, the startup inventory of orphaned
# validator session directories, the successor probe and the manager wiring.
add_executable(test-startup-catchup-policy test/test-td-main.cpp test/test-startup-catchup-policy.cpp)
target_include_directories(test-startup-catchup-policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-startup-catchup-policy PRIVATE tos_crypto tdutils)
add_executable(test-startup-catchup-driver test/test-td-main.cpp test/test-startup-catchup-driver.cpp)
target_include_directories(test-startup-catchup-driver PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-startup-catchup-driver PRIVATE tos_crypto tdactor tdutils)
add_executable(test-startup-catchup-probe test/test-td-main.cpp test/test-startup-catchup-probe.cpp)
target_include_directories(test-startup-catchup-probe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-startup-catchup-probe PRIVATE full-node validator-common tos_validator tos_crypto tdutils
                      tdactor adnl overlay tl_api dht)
add_executable(test-archive-prefetch test/test-td-main.cpp test/test-archive-prefetch.cpp)
target_include_directories(test-archive-prefetch PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-archive-prefetch PRIVATE tdactor tdutils)
add_executable(test-startup-catchup-importer test/test-td-main.cpp test/test-startup-catchup-importer.cpp)
target_include_directories(test-startup-catchup-importer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-startup-catchup-importer PRIVATE validator full-node validator-common validator-db
                      tos_validator tos_db tos_crypto tdutils tdactor)
if (USE_QUIC)
  add_executable(test-startup-catchup-manager test/test-td-main.cpp test/test-startup-catchup-manager.cpp)
  target_include_directories(test-startup-catchup-manager PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
  target_link_libraries(test-startup-catchup-manager PRIVATE validator validator-common validator-db full-node quic
                        tos_validator tos_block tos_crypto tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 adnl
                        overlay dht tl_api tdactor tdutils)
  tos_test(test-startup-catchup-manager)
endif()
add_executable(test-startup-orphan-reconcile test/test-td-main.cpp test/test-startup-orphan-reconcile.cpp)
target_include_directories(test-startup-orphan-reconcile PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-startup-orphan-reconcile PRIVATE tos_validator validator-common validator-db full-node
                      tos_db tos_crypto tdutils tdactor adnl overlay tl_api dht)

add_executable(test-json-rpc-explorer test/test-td-main.cpp test/test-json-rpc-explorer.cpp)
target_link_libraries(test-json-rpc-explorer PRIVATE json-rpc-explorer control-getter)
target_compile_definitions(test-json-rpc-explorer PRIVATE EXPLORER_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/explorer-finality")
add_executable(test-json-rpc-parse test/test-td-main.cpp test/test-json-rpc-parse.cpp)
target_link_libraries(test-json-rpc-parse PRIVATE json-rpc-parse tos_crypto tdutils)
add_executable(test-json-rpc-contract test/test-td-main.cpp test/test-json-rpc-contract.cpp)
target_link_libraries(test-json-rpc-contract PRIVATE json-rpc-parse tdutils)
# Groundwork for the read-only operator interfaces: verification of creator-statistics and
# configuration proofs on states built in-process. Test code only.
add_library(ro-interfaces-test-support STATIC
  test/ro-interfaces/creator-stats-proof.cpp test/ro-interfaces/creator-stats-proof.h
  test/ro-interfaces/synthetic-mc-state.cpp test/ro-interfaces/synthetic-mc-state.h
  test/ro-interfaces/timing-verdict.h)
target_include_directories(ro-interfaces-test-support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/test)
target_link_libraries(ro-interfaces-test-support PUBLIC tos_block tos_crypto tdutils)
add_executable(test-ro-creator-stats-proof test/test-ro-creator-stats-proof.cpp)
target_link_libraries(test-ro-creator-stats-proof PRIVATE ro-interfaces-test-support)
add_executable(ro-capacity-trial test/ro-interfaces/ro-capacity-trial.cpp)
target_link_libraries(ro-capacity-trial PRIVATE ro-interfaces-test-support)
add_dependencies(all-tests ro-capacity-trial)
# Not a registered test: it needs a running lite server. Built with the tests so it keeps
# compiling.
add_executable(ro-lite-probe test/ro-interfaces/ro-lite-probe.cpp)
target_include_directories(ro-lite-probe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ro-lite-probe PRIVATE ro-interfaces-test-support lite-client-common tl_api tdactor tdutils)
add_dependencies(all-tests ro-lite-probe)
add_executable(test-json-rpc-storage test/test-td-main.cpp test/test-json-rpc-storage.cpp)
target_link_libraries(test-json-rpc-storage PRIVATE validator-engine-json-rpc json-rpc-storage tos_block tos_crypto tdutils)
add_executable(test-account-model-detection test/test-td-main.cpp test/test-account-model-detection.cpp)
target_link_libraries(test-account-model-detection PRIVATE json-rpc-account-model tos_crypto tdutils)
add_executable(test-json-rpc-source-ip test/test-json-rpc-source-ip.cpp)
target_include_directories(test-json-rpc-source-ip PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-source-ip PRIVATE tdutils)
add_executable(test-json-rpc-listen-policy test/test-json-rpc-listen-policy.cpp)
target_include_directories(test-json-rpc-listen-policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-listen-policy PRIVATE tdutils)
add_executable(test-json-rpc-signing-payload test/test-json-rpc-signing-payload.cpp)
target_include_directories(test-json-rpc-signing-payload PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-signing-payload PRIVATE tdutils)

add_executable(test-http-server-limits test/test-td-main.cpp test/test-http-server-limits.cpp)
target_link_libraries(test-http-server-limits PRIVATE toshttp tdactor tdutils)

# The real JSON-RPC server and listener, driven over loopback TCP.
add_executable(test-json-rpc-transport test/test-td-main.cpp test/test-json-rpc-transport.cpp)
target_link_libraries(test-json-rpc-transport PRIVATE validator-engine-json-rpc tos-service-common)
# The restricted-wallet delegation views the account-capability handlers call,
# against a fake liteserver.
add_executable(test-json-rpc-account-capability test/test-td-main.cpp test/test-json-rpc-account-capability.cpp)
target_link_libraries(test-json-rpc-account-capability PRIVATE validator-engine-json-rpc)
# getBlockProduction: its proof readers and renderer against synthetic states,
# the server against a scripted backend, and the stored vectors.
add_executable(test-json-rpc-production test/test-json-rpc-production.cpp)
target_link_libraries(test-json-rpc-production PRIVATE validator-engine-json-rpc ro-interfaces-test-support)
target_compile_definitions(test-json-rpc-production PRIVATE
  BLOCK_PRODUCTION_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/json-rpc/vectors/block-production")
# getValidatorNodeInfos: the reading of the node build record cache as the
# lite-server query carries it and as the result shows it, the server against
# a scripted backend, and the stored vectors.
add_executable(test-json-rpc-node-infos test/test-json-rpc-node-infos.cpp)
target_link_libraries(test-json-rpc-node-infos PRIVATE validator-engine-json-rpc validator-nodeinfo-lite
                      validator-nodeinfo-receiver)
target_compile_definitions(test-json-rpc-node-infos PRIVATE
  VALIDATOR_NODE_INFOS_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/json-rpc/vectors/validator-node-infos")

# The node build record: encoding, acceptance rules, cache and summary, against
# hand-stated tables, the stored vectors and random input.
add_executable(test-node-build-record test/test-node-build-record.cpp)
target_link_libraries(test-node-build-record PRIVATE validator-nodeinfo-members tl-utils keys)
target_compile_definitions(test-node-build-record PRIVATE
  NODE_BUILD_RECORD_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/nodeinfo/vectors/record")

# The receiving side of the node build record without a network: from one
# delivery of the overlay's entry to the cache, the refresh of the validator
# sets, and the counters.
add_executable(test-node-build-record-receive test/test-td-main.cpp test/test-node-build-record-receive.cpp)
target_link_libraries(test-node-build-record-receive PRIVATE validator-nodeinfo-receiver tl-utils keys)

# The sending side of the node build record without actors or clocks: the
# node's own seats, the schedule of its records, their `issued_at` and what
# they state about the build, against what getVersion states.
add_executable(test-node-build-record-send test/test-td-main.cpp test/test-node-build-record-send.cpp)
target_link_libraries(test-node-build-record-send PRIVATE validator-nodeinfo-sender json-rpc-parse tl-utils keys git)

# The node build record in the production full node and its production
# masterchain shard actor, over a stand-in overlay manager: which deliveries
# feed the cache, how key blocks refresh it, and what the node's collector
# reports.
add_executable(test-full-node-build-record test/test-td-main.cpp test/test-full-node-build-record.cpp)
target_include_directories(test-full-node-build-record PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-full-node-build-record PRIVATE full-node validator overlay tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common git)
target_compile_definitions(test-full-node-build-record PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# The QUIC addresses of custom overlays, from the configuration to the peer table.
add_executable(test-custom-overlay-addresses test/test-td-main.cpp test/test-custom-overlay-addresses.cpp)
target_include_directories(test-custom-overlay-addresses PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-custom-overlay-addresses PRIVATE full-node validator overlay tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common git)
target_compile_definitions(test-custom-overlay-addresses PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# What the production full node knows when it decides to leave the public network, and what it does.
# Its masterchain states hold the compiled registry contract, so it needs the generated code.
add_executable(test-isolation-mode test/test-td-main.cpp test/test-isolation-mode.cpp)
target_include_directories(test-isolation-mode PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_BINARY_DIR}/crypto)
add_dependencies(test-isolation-mode gen_fif)
target_link_libraries(test-isolation-mode PRIVATE full-node validator overlay tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common git)
target_compile_definitions(test-isolation-mode PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

if (TOS_INTERNAL_ANSWER_FAULT_INJECTION)
  # What a test build notes about its downloads. In no ordinary build.
  add_executable(test-noted-downloads test/test-td-main.cpp test/test-noted-downloads.cpp)
  target_link_libraries(test-noted-downloads PRIVATE validator-test-downloads tos_crypto tdutils)
endif()

# The download queries the production shard actor serves: what each asks of the
# validator manager, its answer, and what admission refuses.
add_executable(test-full-node-downloads test/test-td-main.cpp test/test-full-node-downloads.cpp)
target_include_directories(test-full-node-downloads PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-full-node-downloads PRIVATE full-node validator overlay tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common git quic)
target_compile_definitions(test-full-node-downloads PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# Numbered creation and deletion of overlays: the production overlay manager
# over a simulated transport, called directly and through the actors of the
# public and the internal overlays.
add_executable(test-overlay-instances test/test-td-main.cpp test/test-overlay-instances.cpp
  test/plumtree/transport.cpp test/plumtree/scheduler.cpp test/plumtree/util.cpp)
target_include_directories(test-overlay-instances PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-overlay-instances PRIVATE full-node validator overlay adnl adnltest dht tos_block tos_crypto
                      tos_mldsa44 tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common
                      git)
target_compile_definitions(test-overlay-instances PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# User messages of relays in the internal overlays: production full nodes and
# overlay actors over the production overlay manager, with messages handed over
# in memory.
add_executable(test-relay-externals test/test-td-main.cpp test/test-relay-externals.cpp
  test/plumtree/transport.cpp test/plumtree/scheduler.cpp test/plumtree/util.cpp)
target_include_directories(test-relay-externals PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-relay-externals PRIVATE full-node validator overlay adnl adnltest dht tos_block tos_crypto
                      tos_mldsa44 tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common
                      git)
target_compile_definitions(test-relay-externals PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# The node's own build records in the production full node and its production
# masterchain shard actor, over a stand-in overlay manager and the test's
# clocks: who sends, when, and that the own record reaches the cache only
# through the overlay's entry.
add_executable(test-full-node-build-record-send test/test-td-main.cpp test/test-full-node-build-record-send.cpp)
target_include_directories(test-full-node-build-record-send PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-full-node-build-record-send PRIVATE full-node validator overlay tos_block tos_crypto
                      tos_mldsa44 tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common
                      git)
target_compile_definitions(test-full-node-build-record-send PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# Drives real CONNECT tunnel actors, and runs the RLDP proxy binary to check
# how it reads its limits.
add_executable(test-rldp-http-tunnel test/test-td-main.cpp test/test-rldp-http-tunnel.cpp)
target_link_libraries(test-rldp-http-tunnel PRIVATE rldp-http-tunnel tdactor tdutils)
target_compile_definitions(test-rldp-http-tunnel PRIVATE RLDP_HTTP_PROXY_BINARY="$<TARGET_FILE:rldp-http-proxy>")
add_dependencies(test-rldp-http-tunnel rldp-http-proxy)

# Checks that a bare listen port is unreachable from a non-loopback address,
# for HttpServer and for the http-proxy binary. It has its own main: without
# such an address it fails, unless TOS_TEST_ALLOW_LOOPBACK_ONLY=1 asks for a
# reported skip (exit 77).
add_executable(test-reserved-tcp-port test/test-reserved-tcp-port.cpp)
target_include_directories(test-reserved-tcp-port PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(test-http-listen-address test/test-http-listen-address.cpp)
target_link_libraries(test-http-listen-address PRIVATE toshttp tdactor tdutils)
target_compile_definitions(test-http-listen-address PRIVATE HTTP_PROXY_BINARY="$<TARGET_FILE:http-proxy>")
add_dependencies(test-http-listen-address http-proxy)

add_executable(test-wallet-message-processor test/test-td-main.cpp test/test-wallet-message-processor.cpp)
target_link_libraries(test-wallet-message-processor PRIVATE tos_validator smc-envelope tos_crypto tdutils)

add_executable(test-vm-exception-hardening test/test-td-main.cpp test/test-vm-exception-hardening.cpp)
target_link_libraries(test-vm-exception-hardening PRIVATE tos_validator tos_crypto common tdutils tos_block keys)

add_executable(test-validate-query-rules test/test-td-main.cpp test/test-validate-query-rules.cpp)
# The validator factory references ApplyBlock, whose implementation is in validator-common.
target_link_libraries(test-validate-query-rules PRIVATE tos_validator validator-common validator-db tos_crypto common tdutils tos_block keys)

if (UNIX AND NOT TOS_ONLY_TOSLIB AND NOT USE_EMSCRIPTEN AND NOT EMSCRIPTEN)
  add_executable(test-state-download-recovery test/test-state-download-recovery.cpp)
  # GNU ld cannot revisit validator.a when fabric.cpp later needs BlockHandleImpl.
  # Supply validator-common's production objects directly, as the catch-up tests do.
  target_link_libraries(test-state-download-recovery PRIVATE validator validator-common full-node tos_block tos_crypto tdutils tdactor adnl keyring)
endif()

add_executable(test-download-state-budget test/test-download-state-budget.cpp)
# Link tos_crypto for vm::std_boc_serialize / std_boc_deserialize, used by
# the OnDisk corruption regression to assemble a known-good shard-state BoC
# and verify that the BoC layer + root-hash compare reject every flavor of
# tempfile corruption (mid-payload byte flip, CRC32C trailer wipe, content
# swap with valid BoC envelope).
target_link_libraries(test-download-state-budget PRIVATE validator full-node tos_crypto tdutils tdactor adnl overlay tl_api dht)

# Codex review follow-up (2026-07-21): DownloadNextBlocks::validate_next_blocks_full
# batch-shape regression -- pins the MAX_BLOCKS size cap and the empty-block
# rejection for the b8c0acaf parallel-block-download port.
add_executable(test-download-next-blocks-validation test/test-download-next-blocks-validation.cpp)
target_link_libraries(test-download-next-blocks-validation PRIVATE full-node tos_crypto tdutils tdactor adnl overlay tl_api dht)

# The production download actors against a server shard whose admission
# refuses them for capacity: answered refusals, token release, retries and
# query deadlines, over the overlay and the external-client path.
add_executable(test-download-refusal-answers test/test-download-refusal-answers.cpp)
target_include_directories(test-download-refusal-answers PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-download-refusal-answers PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common quic)
target_compile_definitions(test-download-refusal-answers PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# How long an RLDP answer with its own delivery deadline is kept: over RLDP
# alone, through the overlay manager's buffer, and through a production
# full-node shard and its admission to the production downloader.
add_executable(test-rldp2-refusal-lifetime test/test-rldp2-refusal-lifetime.cpp)
target_include_directories(test-rldp2-refusal-lifetime PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-rldp2-refusal-lifetime PRIVATE validator full-node tos_block tos_crypto tos_mldsa44
                      tos_pq_consensus_signer tos_pq_consensus tl_lite_api tdutils tddb validator-common adnl adnltest
                      overlay rldp2 dht tl_api)
target_compile_definitions(test-rldp2-refusal-lifetime PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")

# Retry policy of a consensus group: the initial chain-state resolution and
# the acceptance of finalized blocks.
add_executable(test-consensus-retry-backoff test/test-td-main.cpp test/test-consensus-retry-backoff.cpp)
target_include_directories(test-consensus-retry-backoff PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-consensus-retry-backoff PRIVATE tdactor tdutils)

# A production consensus group retired while the manager withholds its initial
# chain state is destroyed at once, and a late answer starts nothing: a
# zero-state group destroyed, and a non-zero-state group retired with its
# database closed, reported and kept.
add_executable(test-bridge-retirement test/validator/consensus/test-bridge-retirement.cpp)
target_include_directories(test-bridge-retirement PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-bridge-retirement PRIVATE validator validator-common validator-db full-node tos_validator
                      tos_block tos_crypto tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 adnl adnltest overlay
                      rldp2 dht tl_api tdactor tdutils)

# The production block accepter reports a finalized block accepted exactly
# when the manager accepted it: never after a cancelled or permanently failed
# acceptance, nor after the accepter was stopped.
add_executable(test-block-accepter test/validator/consensus/test-block-accepter.cpp)
target_include_directories(test-block-accepter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                           ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
target_link_libraries(test-block-accepter PRIVATE validator tos_validator smc-envelope tos_block tos_crypto
                      tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 adnl overlay dht tl_api tl-utils tdactor
                      tdutils)

add_executable(test-pq-network-parser-resource test/pq-native/pq-network-parser-resource-test.cpp)
target_link_libraries(test-pq-network-parser-resource PRIVATE full-node tos_crypto tdutils tdactor adnl overlay tl_api dht
                      tl_lite_api tl-lite-utils tos_mldsa44 tos_pq_consensus)

add_executable(test-pq-signature-persistence test/pq-native/pq-signature-persistence-test.cpp)
target_link_libraries(test-pq-signature-persistence PRIVATE tos_validator validator-common validator-db full-node tos_db
                      tos_crypto tdutils tdactor adnl overlay tl_api dht tos_mldsa44 tos_pq_consensus_signer
                      tos_pq_consensus)

# Phase B Step 8 — five invariant regression tests for the true
# CellDb-backed streaming importer (replacement-hash equality, no
# full-DAG residency, crash/abort no partial state, lazy load, hash
# mismatch). Links the same surfaces test-download-state-budget pulls
# (validator provides the production factories and database lifecycle;
# tos_db provides MemoryKeyValue + CellStorer; tos_crypto carries
# CellDbExtCell + DynamicBagOfCellsDb).
add_executable(test-celldb-streaming-import test/test-celldb-streaming-import.cpp)
target_link_libraries(test-celldb-streaming-import PRIVATE validator full-node tos_db tos_crypto tdutils tdactor adnl overlay tl_api dht)

# A decrement of a never-stored cell must stop the in-memory cell database; the abort
# runs in a re-executed child of the test (see the file).
add_executable(test-inmemory-celldb-dec test/test-inmemory-celldb-dec.cpp)
target_link_libraries(test-inmemory-celldb-dec PRIVATE tos_db tddb tdutils)
add_executable(test-celldb-actor-restart test/test-celldb-actor-restart.cpp)
target_link_libraries(test-celldb-actor-restart PRIVATE validator-common validator-db full-node tos_db tos_crypto tdutils tdactor adnl overlay tl_api dht)

add_executable(test-validator-options test/test-validator-options.cpp)
target_link_libraries(test-validator-options PRIVATE validator-common)

add_executable(test-block-handle-flags test/test-block-handle-flags.cpp)
target_link_libraries(test-block-handle-flags PRIVATE validator-common)

add_executable(test-keyring-temp-key test/test-keyring-temp-key.cpp)
target_link_libraries(test-keyring-temp-key PRIVATE keyring keys)

add_executable(test-rldp2-connection-limits test/test-td-main.cpp test/test-rldp2-connection-limits.cpp)
target_include_directories(test-rldp2-connection-limits PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-rldp2-connection-limits PRIVATE adnl tdutils)

add_executable(test-promise-loss-contract test/test-td-main.cpp test/test-promise-loss-contract.cpp)
target_include_directories(test-promise-loss-contract PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-promise-loss-contract PRIVATE tdactor tdutils)

add_executable(test-json-rpc-handler-guard test/test-td-main.cpp test/test-json-rpc-handler-guard.cpp)
target_include_directories(test-json-rpc-handler-guard PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-handler-guard PRIVATE tdactor tdutils tos_crypto)

add_executable(test-json-rpc-rate-gate test/test-td-main.cpp test/test-json-rpc-rate-gate.cpp)
target_include_directories(test-json-rpc-rate-gate PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-rate-gate PRIVATE tdutils)

add_executable(test-json-rpc-payload-waiter test/test-json-rpc-payload-waiter.cpp)
target_include_directories(test-json-rpc-payload-waiter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-json-rpc-payload-waiter PRIVATE toshttp tdactor tdutils)

add_executable(test-health-pq-signer test/test-health-pq-signer.cpp)
target_include_directories(test-health-pq-signer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-pq-signer PRIVATE tos_pq_consensus_signer tos_pq_consensus tos_mldsa44)

add_executable(test-health-native-snapshot test/test-health-native-snapshot.cpp)
target_include_directories(test-health-native-snapshot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-native-snapshot PRIVATE metrics tdactor tdutils)

add_executable(test-health-core-registry test/test-health-core-registry.cpp)
target_include_directories(test-health-core-registry PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-core-registry PRIVATE metrics tdutils)

add_executable(test-health-diagnostic-action test/test-health-diagnostic-action.cpp)
target_include_directories(test-health-diagnostic-action PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-diagnostic-action PRIVATE metrics tdutils)
foreach(diagnostic_test producer ipc)
  add_executable(test-health-diagnostic-${diagnostic_test}
    tools/node-health-monitor/tests/native/diagnostic-${diagnostic_test}.cpp)
  target_include_directories(test-health-diagnostic-${diagnostic_test} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_options(test-health-diagnostic-${diagnostic_test} PRIVATE -UNDEBUG)
  target_link_libraries(test-health-diagnostic-${diagnostic_test} PRIVATE tdutils)
endforeach()

add_executable(test-health-source-policy test/test-health-source-policy.cpp)
target_include_directories(test-health-source-policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-source-policy PRIVATE tdutils)

add_executable(test-health-collector-completion test/test-health-collector-completion.cpp)
target_include_directories(test-health-collector-completion PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-collector-completion PRIVATE metrics tdactor tdutils)

add_executable(test-health-collector-timestamps test/test-health-collector-timestamps.cpp)
target_include_directories(test-health-collector-timestamps PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-collector-timestamps PRIVATE metrics tdactor tdutils)

add_executable(test-health-collector-budget tools/node-health-monitor/tests/native/collector-budget.cpp)
target_include_directories(test-health-collector-budget PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-collector-budget PRIVATE metrics tdactor tdutils)

add_executable(test-health-publisher-bench test/test-health-publisher-bench.cpp)
target_include_directories(test-health-publisher-bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-health-publisher-bench PRIVATE metrics tdutils)

add_executable(test-sync-stall-alerts test/test-td-main.cpp test/test-sync-stall-alerts.cpp)
target_include_directories(test-sync-stall-alerts PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-sync-stall-alerts PRIVATE tdutils)

add_executable(test-metrics-label-bound test/test-td-main.cpp test/test-metrics-label-bound.cpp)
target_include_directories(test-metrics-label-bound PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-metrics-label-bound PRIVATE metrics tdactor tdutils)

add_executable(test-rldp2-inbound-transfer-bound test/test-td-main.cpp test/test-rldp2-inbound-transfer-bound.cpp)
target_include_directories(test-rldp2-inbound-transfer-bound PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-rldp2-inbound-transfer-bound PRIVATE rldp2 adnl tdutils)

add_executable(test-rldp2-decoder-heap test/rldp2-decoder-heap-measure.cpp)
target_include_directories(test-rldp2-decoder-heap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-rldp2-decoder-heap PRIVATE tdfec tdutils)

add_executable(test-rldp2-inbound-budget test/test-td-main.cpp test/test-rldp2-inbound-budget.cpp)
target_include_directories(test-rldp2-inbound-budget PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-rldp2-inbound-budget PRIVATE rldp2 adnl fec tdfec tdutils)

add_executable(test-collator-node-limits test/test-collator-node-limits.cpp)
target_include_directories(test-collator-node-limits PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-collator-node-limits PRIVATE tdutils)

add_executable(test-consensus-config-admission test/test-td-main.cpp test/test-consensus-config-admission.cpp)
target_link_libraries(test-consensus-config-admission PRIVATE tos_block tos_crypto tdutils)

add_executable(test-weak-ptr-registry test/test-td-main.cpp test/test-weak-ptr-registry.cpp)
target_include_directories(test-weak-ptr-registry PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-weak-ptr-registry PRIVATE tdutils)

add_executable(test-http test/test-http.cpp)
target_link_libraries(test-http PRIVATE toshttp)

# Slice 1 Stage 4 gas-parity harness — pre-compile the migrated reference
# contracts (.fc and .tol) into .boc files so the runtime fixture in
# emulator/test/slice-1-stage-4-gas-parity-fixture.cpp can read them via
# td::read_file rather than shelling out to func/tol/fift at test time.
# Supports the retained gas-parity fixture set.
set(SLICE1_GAS_PARITY_DIR ${CMAKE_CURRENT_BINARY_DIR}/slice1-gas-parity)
file(MAKE_DIRECTORY ${SLICE1_GAS_PARITY_DIR})

# Compile a .tol source to a .boc. Tol's --boc-output emits the BoC
# write directive into its .fif output; running fift on that .fif then
# materializes the .boc on disk. The stdlib and the sibling contract files
# are dependencies too: contracts import them, and a BoC that outlives an edit
# to an imported file silently tests old code.
file(GLOB SLICE1_TOL_STDLIB_SOURCES CONFIGURE_DEPENDS
     ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/tol-stdlib/*.tol
     ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/*.tol)
function(slice1_tol_to_boc TOL_SOURCE OUT_BOC)
    get_filename_component(_stem ${OUT_BOC} NAME_WE)
    set(_fif ${SLICE1_GAS_PARITY_DIR}/${_stem}.fif)
    add_custom_command(
        OUTPUT ${OUT_BOC}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:tol> --boc-output ${OUT_BOC} -o ${_fif} ${TOL_SOURCE}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:fift> ${_fif}
        WORKING_DIRECTORY ${SLICE1_GAS_PARITY_DIR}
        DEPENDS tol fift ${TOL_SOURCE} ${SLICE1_TOL_STDLIB_SOURCES}
        COMMENT "Compiling Tol contract ${_stem} -> ${OUT_BOC}"
        VERBATIM
    )
endfunction()

# Compile FunC sources (one or more .fc files) to a .boc. func -W emits
# the BoC write directive into its .fif output; running fift on that .fif
# materializes the .boc on disk. The positional arguments are the compiler's
# inputs; INCLUDES lists the files they #include, which func reads on its own
# and which must not be passed to it again, so an edit to one rebuilds the BoC.
function(slice1_func_to_boc OUT_BOC WORKING_DIR)
    cmake_parse_arguments(ARG "" "" "INCLUDES" ${ARGN})
    get_filename_component(_stem ${OUT_BOC} NAME_WE)
    set(_fif ${SLICE1_GAS_PARITY_DIR}/${_stem}.fif)
    set(_sources ${ARG_UNPARSED_ARGUMENTS})
    add_custom_command(
        OUTPUT ${OUT_BOC}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:func> -W ${OUT_BOC} -A -P -o ${_fif} ${_sources}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:fift> ${_fif}
        WORKING_DIRECTORY ${WORKING_DIR}
        DEPENDS func fift ${_sources} ${ARG_INCLUDES}
        COMMENT "Compiling FunC contract ${_stem} -> ${OUT_BOC}"
        VERBATIM
    )
endfunction()

set(SLICE1_GAS_PARITY_TOKEN_MINTER_FUNC_BOC ${SLICE1_GAS_PARITY_DIR}/token-minter-func.boc)
set(SLICE1_GAS_PARITY_TOKEN_MINTER_TOL_BOC  ${SLICE1_GAS_PARITY_DIR}/token-minter-tol.boc)
set(SLICE1_GAS_PARITY_TOKEN_WALLET_FUNC_BOC ${SLICE1_GAS_PARITY_DIR}/token-wallet-func.boc)
set(SLICE1_GAS_PARITY_TOKEN_WALLET_TOL_BOC  ${SLICE1_GAS_PARITY_DIR}/token-wallet-tol.boc)
set(SLICE1_GAS_PARITY_WALLET_V5_FUNC_BOC     ${SLICE1_GAS_PARITY_DIR}/wallet-v5-func.boc)
set(SLICE1_GAS_PARITY_WALLET_V5_TOL_BOC      ${SLICE1_GAS_PARITY_DIR}/wallet-v5-tol.boc)
set(SLICE5_RECEIVE_CONTEXT_TOL_BOC            ${SLICE1_GAS_PARITY_DIR}/slice5-receive-context-tol.boc)
set(TOS_REPORT_BOND_ORACLE_BOC                ${SLICE1_GAS_PARITY_DIR}/tos-report-bond-oracle.boc)

slice1_tol_to_boc(${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/token-minter.tol
                  ${SLICE1_GAS_PARITY_TOKEN_MINTER_TOL_BOC})
slice1_tol_to_boc(${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/token-wallet.tol
                  ${SLICE1_GAS_PARITY_TOKEN_WALLET_TOL_BOC})
slice1_tol_to_boc(${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/wallet-v5.tol
                  ${SLICE1_GAS_PARITY_WALLET_V5_TOL_BOC})
slice1_tol_to_boc(${CMAKE_CURRENT_SOURCE_DIR}/emulator/test/slice-5-receive-context.tol
                  ${SLICE5_RECEIVE_CONTEXT_TOL_BOC})
slice1_tol_to_boc(${CMAKE_CURRENT_SOURCE_DIR}/examples/slice5/tos-report-bond-oracle/src/tos-report-bond-oracle.tol
                  ${TOS_REPORT_BOND_ORACLE_BOC})

slice1_func_to_boc(${SLICE1_GAS_PARITY_TOKEN_MINTER_FUNC_BOC}
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/token-minter.fc
                   INCLUDES
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/stdlib.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/params.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/constants.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/token-utils.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/op-codes.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-minter/imports/utils.fc)
slice1_func_to_boc(${SLICE1_GAS_PARITY_TOKEN_WALLET_FUNC_BOC}
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/token-wallet.fc
                   INCLUDES
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/stdlib.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/params.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/constants.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/token-utils.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/op-codes.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests/legacy_tests/token-wallet/imports/utils.fc)
# wallet-v5 lives at crypto/smartcont/wallet-v5-code.fc per the
# migration playbook (verified via the find search in this slice's
# closure work). It depends on crypto/smartcont/stdlib.fc, which is
# passed first so its #pragma version >=0.4.4 declarations are in
# scope when the contract sources are parsed.
slice1_func_to_boc(${SLICE1_GAS_PARITY_WALLET_V5_FUNC_BOC}
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/stdlib.fc
                   ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/wallet-v5-code.fc
                   INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/auth-extension.fc
                            ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/wallet-v5-action-list.fc
                            ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/strong-ed25519-key.fc)

# Compile a production FunC contract from crypto/smartcont to a .boc, with
# stdlib.fc first. ARGN lists the library files the contract includes, so an
# edit to any of them rebuilds the BoC instead of leaving a stale one.
function(smartcont_func_to_boc OUT_BOC SOURCE)
    get_filename_component(_stem ${OUT_BOC} NAME_WE)
    set(_fif ${SLICE1_GAS_PARITY_DIR}/${_stem}.fif)
    set(_dir ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont)
    set(_deps)
    foreach(_lib ${ARGN})
        list(APPEND _deps ${_dir}/${_lib})
    endforeach()
    add_custom_command(
        OUTPUT ${OUT_BOC}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:func> -W ${OUT_BOC} -A -P -o ${_fif} ${_dir}/stdlib.fc ${_dir}/${SOURCE}
        COMMAND ${CMAKE_COMMAND} -E env FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib
                $<TARGET_FILE:fift> ${_fif}
        WORKING_DIRECTORY ${_dir}
        DEPENDS func fift ${_dir}/stdlib.fc ${_dir}/${SOURCE} ${_deps}
        COMMENT "Compiling FunC contract ${SOURCE} -> ${OUT_BOC}"
        VERBATIM
    )
endfunction()

set(MULTISIG_WALLET_BOC ${SLICE1_GAS_PARITY_DIR}/multisig-wallet.boc)
set(MULTISIG_ORDER_BOC  ${SLICE1_GAS_PARITY_DIR}/multisig-order.boc)
smartcont_func_to_boc(${MULTISIG_WALLET_BOC} multisig-wallet-code.fc multisig-order.fc)
smartcont_func_to_boc(${MULTISIG_ORDER_BOC} multisig-order-code.fc multisig-order.fc)
set(HIGHLOAD_WALLET_V3_BOC ${SLICE1_GAS_PARITY_DIR}/highload-wallet-v3.boc)
smartcont_func_to_boc(${HIGHLOAD_WALLET_V3_BOC} highload-wallet-v3-code.fc replay-guard.fc strong-ed25519-key.fc)

add_custom_target(smartcont_fixture_contracts
    DEPENDS
        ${MULTISIG_WALLET_BOC}
        ${MULTISIG_ORDER_BOC}
        ${HIGHLOAD_WALLET_V3_BOC}
)

add_custom_target(slice1_gas_parity_contracts ALL
    DEPENDS
        ${SLICE1_GAS_PARITY_TOKEN_MINTER_FUNC_BOC}
        ${SLICE1_GAS_PARITY_TOKEN_MINTER_TOL_BOC}
        ${SLICE1_GAS_PARITY_TOKEN_WALLET_FUNC_BOC}
        ${SLICE1_GAS_PARITY_TOKEN_WALLET_TOL_BOC}
        ${SLICE1_GAS_PARITY_WALLET_V5_FUNC_BOC}
        ${SLICE1_GAS_PARITY_WALLET_V5_TOL_BOC}
)

add_custom_target(slice5_receive_context_contract
    DEPENDS
        ${SLICE5_RECEIVE_CONTEXT_TOL_BOC}
)

add_custom_target(tos_report_bond_oracle_contract
    DEPENDS
        ${TOS_REPORT_BOND_ORACLE_BOC}
)

add_executable(test-emulator
        test/test-td-main.cpp
        emulator/test/emulator-tests.cpp
        # Slice 1 conformance fixtures (https://github.com/tosnetwork/doc/blob/main/tos-blockchain/tos-message-policy.md v6
        # §3.4 / §6.2 / §10.1).
        emulator/test/slice-1-account-state-fixtures.cpp
        emulator/test/slice-1-failure-phase-fixtures.cpp
        emulator/test/slice-1-extra-flags-fixtures.cpp
        emulator/test/slice-1-boc-envelope-fuzz-fixture.cpp
        emulator/test/slice-1-stage-2-roundtrip-fixture.cpp
        # Slice 1 Stage 4 gas-parity harness; reads the .boc files
        # materialized by the slice1_gas_parity_contracts target above.
        emulator/test/slice-1-stage-4-gas-parity-fixture.cpp
        # Slice 3 Stage 1 deterministic replay harness.
        emulator/test/slice-3-replay-fixture.cpp
        # Slice 6 Stage 1 delivery-SLA canonical cell-shape fixtures.
        emulator/test/slice-6-stage1-delivery-fixtures.cpp
        # Slice 6 Stage 2 scheduled-message predicate fixtures.
        emulator/test/slice-6-stage2-schedule-fixtures.cpp
        # Slice 6 Stage 4 monitor/link predicate fixtures.
        emulator/test/slice-6-stage4-monitor-fixtures.cpp
        # Slice 6 Stage 5 supervision/restart-intensity predicate fixtures.
        emulator/test/slice-6-stage5-supervision-fixtures.cpp
        # Slice 6 Stage 6 capability-grant predicate fixtures.
        emulator/test/slice-6-stage6-capability-fixtures.cpp
        # Slice 6 Stage 8 system-service dogfood predicate fixtures.
        emulator/test/slice-6-stage8-dogfood-fixtures.cpp
        # Slice 6 PR #6 deploy activation version-gate fixture.
        emulator/test/slice-6-deploy-activation-version-fixture.cpp
        # Slice 5 receive-context harness for production receive handlers.
        emulator/test/slice-5-receive-context-fixture.cpp
        emulator/test/tos-report-bond-oracle-fixture.cpp
        # TVM v14/v15 transaction-layer version-gate boundary tests (the upstream
        # implementation ships v14/v15 with no dedicated regression tests to port).
        emulator/test/tvm-v14-v15-transaction-fixture.cpp
        # VmState::max_library_loads enforcement (ConfigParam 43's
        # max_transaction_library_loads was parsed but never wired to the VM).
        emulator/test/vm-library-loads-fixture.cpp
        # ConfigParam 43 end-to-end through a real block::transaction::Transaction
        # (Codex review follow-up, 2026-07-21): closes the gap between the
        # VmState-level test above and the TL-B parse test in
        # tvm-v14-v15-transaction-fixture.cpp.
        emulator/test/config-param-43-transaction-fixture.cpp
        # Gas of messages to contracts listed as precompiled in ConfigParam 45.
        emulator/test/precompiled-external-message-fixture.cpp
        # Measures the token wallet fee profile against this build and checks
        # the config-priced transfer/burn requirements end to end.
        emulator/test/token-wallet-fee-profile-fixture.cpp
        # Measures the multisig fee profile against this build of the parent
        # and order contracts.
        emulator/test/multisig-fee-profile-fixture.cpp
        # High-volume wallet requests through a real action phase.
        emulator/test/highload-wallet-action-phase-fixture.cpp
        # The JSON-RPC estimateFee answer held to the executor: the import fee of
        # the message sendQuery submits, and refusal where the executor rejects.
        emulator/test/json-rpc-import-fee-fixture.cpp)
target_link_libraries(test-emulator PRIVATE emulator fift-lib validator-engine-json-rpc)
add_dependencies(test-emulator slice1_gas_parity_contracts slice5_receive_context_contract tos_report_bond_oracle_contract smartcont_fixture_contracts)
target_compile_definitions(test-emulator PRIVATE
    TOS_GENESIS_ZEROSTATE_FIF="${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/gen-zerostate.fif"
    SLICE1_GAS_PARITY_TOKEN_MINTER_FUNC_BOC="${SLICE1_GAS_PARITY_TOKEN_MINTER_FUNC_BOC}"
    SLICE1_GAS_PARITY_TOKEN_MINTER_TOL_BOC="${SLICE1_GAS_PARITY_TOKEN_MINTER_TOL_BOC}"
    SLICE1_GAS_PARITY_TOKEN_WALLET_FUNC_BOC="${SLICE1_GAS_PARITY_TOKEN_WALLET_FUNC_BOC}"
    SLICE1_GAS_PARITY_TOKEN_WALLET_TOL_BOC="${SLICE1_GAS_PARITY_TOKEN_WALLET_TOL_BOC}"
    SLICE1_GAS_PARITY_WALLET_V5_FUNC_BOC="${SLICE1_GAS_PARITY_WALLET_V5_FUNC_BOC}"
    SLICE1_GAS_PARITY_WALLET_V5_TOL_BOC="${SLICE1_GAS_PARITY_WALLET_V5_TOL_BOC}"
    SLICE5_RECEIVE_CONTEXT_TOL_BOC="${SLICE5_RECEIVE_CONTEXT_TOL_BOC}"
    TOS_REPORT_BOND_ORACLE_BOC="${TOS_REPORT_BOND_ORACLE_BOC}"
    MULTISIG_WALLET_BOC="${MULTISIG_WALLET_BOC}"
    MULTISIG_ORDER_BOC="${MULTISIG_ORDER_BOC}"
    HIGHLOAD_WALLET_V3_BOC="${HIGHLOAD_WALLET_V3_BOC}"
)

get_directory_property(HAS_PARENT PARENT_DIRECTORY)
if (HAS_PARENT)
  set(ALL_TEST_SOURCE
          ${TDUTILS_TEST_SOURCE}
          ${TDACTOR_TEST_SOURCE}
          ${NET_TEST_SOURCE}
          ${TDDB_TEST_SOURCE}
          ${FEC_TEST_SOURCE}
          ${ED25519_TEST_SOURCE}
          ${TOSDB_TEST_SOURCE}
          ${BIGNUM_TEST_SOURCE}
          ${CELLS_TEST_SOURCE}
          PARENT_SCOPE)
endif()
add_library(all_tests INTERFACE)
target_link_libraries(all_tests INTERFACE tdutils tdactor tdnet tdfec tos_db tos_crypto fift-lib)
endif()
#END internal

set(BENCHMARK_FILTER "--filter -Bench")
separate_arguments(BENCHMARK_FILTER)
function(tos_regression_test TEST_NAME)
  tos_test(${TEST_NAME}
    --regression ${CMAKE_CURRENT_SOURCE_DIR}/test/regression-tests.ans
    --regression-cache ${CMAKE_CURRENT_BINARY_DIR}/${TEST_NAME}.regression-cache
    ${BENCHMARK_FILTER})
endfunction()
tos_test(test-ed25519 ${BENCHMARK_FILTER})
tos_test(test-bigint)
tos_regression_test(test-vm)
tos_regression_test(test-fift)
tos_regression_test(test-cells)
tos_test(test-smartcont)
tos_test(test-net)
tos_test(test-tdactor)

#BEGIN toslib
tos_test(test-tdutils ${BENCHMARK_FILTER})
if (UNIX)
  add_test(NAME validator-stderr-logging COMMAND test-tdutils --filter +AsyncStderr)
  set_tests_properties(validator-stderr-logging PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "(^|\n)0 test\\(s\\) passed")
endif()
tos_test(test-toslib-offline)
#END toslib

# FunC tests
if (NOT NIX)
    if (MSVC)
      set(PYTHON_VER "python")
    else()
      set(PYTHON_VER "python3")
    endif()
    add_test(
      NAME test-func
      COMMAND ${PYTHON_VER} run_tests.py tests/
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests)
    if (WIN32)
        set_property(TEST test-func PROPERTY ENVIRONMENT
          "FUNC_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/func.exe"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift.exe"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    else()
        set_property(TEST test-func PROPERTY ENVIRONMENT
          "FUNC_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/func"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    endif()

    # The multisig deployment script: signer order, refused inputs, and the wallet's own
    # check of the state it builds.
    add_test(
      NAME test-new-multisig-wallet
      COMMAND ${PYTHON_VER} ${CMAKE_CURRENT_SOURCE_DIR}/crypto/smartcont/tests/test-new-multisig-wallet.py
              $<TARGET_FILE:fift> ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR})

    add_test(
      NAME test-func-legacy
      COMMAND ${PYTHON_VER} legacy_tester.py
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/crypto/func/auto-tests)
    if (WIN32)
        set_property(TEST test-func-legacy PROPERTY ENVIRONMENT
          "FUNC_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/func.exe"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift.exe"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    else()
        set_property(TEST test-func-legacy PROPERTY ENVIRONMENT
          "FUNC_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/func"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    endif()
endif()

# Tol tests
if (NOT NIX)
    if (MSVC)
      set(PYTHON_VER "python")
    else()
      set(PYTHON_VER "python3")
    endif()
    add_test(
      NAME test-tol
      COMMAND ${PYTHON_VER} tol-tester.py tests/
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/tol-tester)
    if (WIN32)
        set_property(TEST test-tol PROPERTY ENVIRONMENT
          "TOL_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/tol/tol.exe"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift.exe"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    else()
        set_property(TEST test-tol PROPERTY ENVIRONMENT
          "TOL_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/tol/tol"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    endif()
    # Raw inline bytes bypass symbolic continuation-capacity handling.
    add_test(
      NAME test-tol-raw-opcode-capacity
      COMMAND ${PYTHON_VER} ${CMAKE_CURRENT_SOURCE_DIR}/tol-tester/check-raw-opcode-capacity.py
        $<TARGET_FILE:tol> $<TARGET_FILE:fift>)
    set_property(TEST test-tol-raw-opcode-capacity PROPERTY ENVIRONMENT
      "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    # Committed scaffold examples must match `tol new` output, and the tests
    # it generates must pass.
    add_test(
      NAME test-tol-scaffolds
      COMMAND ${PYTHON_VER} check-scaffolds.py
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/tol-tester)
    if (WIN32)
        set_property(TEST test-tol-scaffolds PROPERTY ENVIRONMENT
          "TOL_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/tol/tol.exe"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift.exe"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    else()
        set_property(TEST test-tol-scaffolds PROPERTY ENVIRONMENT
          "TOL_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/tol/tol"
          "FIFT_EXECUTABLE=${CMAKE_CURRENT_BINARY_DIR}/crypto/fift"
          "FIFTPATH=${CMAKE_CURRENT_SOURCE_DIR}/crypto/fift/lib/")
    endif()
endif()

#BEGIN internal
if (NOT TOS_ONLY_TOSLIB)
tos_test(test-adnl)
tos_test(test-adnl-peer-pair-cap)
tos_test(test-adnl-peer-pair-hardening)
tos_test(test-adnl-network-manager)
tos_test(test-quic-endpoints)
tos_test(test-transport-isolation)
tos_test(test-dht)
tos_test(test-rldp2)
tos_test(test-rldp2-connection-cap)
tos_test(test-rldp2-query-eviction)
tos_test(test-rldp-http-proxy-routing)
tos_test(test-overlay)
# Runs the overlay over the real ADNL message path, including a simple broadcast of the
# largest size, which ADNL carries as several datagrams.
set_tests_properties(test-overlay PROPERTIES TIMEOUT 900)
tos_test(test-overlay-plumtree-stats)
tos_test(test-overlay-content-metrics)
tos_test(test-overlay-peer-cleanup)
tos_test(test-overlay-plumtree-policy)
tos_test(test-overlay-twostep-relays)
tos_test(test-current-validator-adnl-ids)
tos_test(test-overlay-plumtree-repair)
tos_test(test-overlay-returning-peers)
tos_test(test-overlay-broadcast-capacity)
tos_test(test-overlay-simple-broadcast-entry)
tos_test(test-overlay-instances)
tos_test(test-relay-externals)
tos_test(test-download-state-budget)
if (NOT USE_EMSCRIPTEN AND NOT EMSCRIPTEN)
  add_test(NAME streaming-boc-cell-bounds COMMAND test-download-state-budget --cell-bounds)
  add_test(NAME state-spool-amplification COMMAND test-download-state-budget --spool-amplification
    ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
  set_tests_properties(state-spool-amplification PROPERTIES TIMEOUT 300)
  add_test(NAME streaming-boc-valid-ondisk COMMAND test-download-state-budget --cell-bounds-ondisk)
  if (TARGET test-state-download-recovery)
    tos_test(test-state-download-recovery ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
    set_tests_properties(test-state-download-recovery PROPERTIES TIMEOUT 1200)
  endif()
endif()
tos_test(test-pq-network-parser-resource)
tos_test(test-pq-signature-persistence)
tos_test(test-validator-transport-authority)
tos_test(test-pending-finality-cache)
tos_test(test-custom-overlay-relay-dedup)
tos_test(test-candidate-data-cache)
tos_test(test-shard-block-confirmations)
tos_test(test-c04-real-state-proof ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
add_test(NAME test-c04-real-state-proof-protocol-three COMMAND test-c04-real-state-proof --protocol-three
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
set_tests_properties(test-c04-real-state-proof-protocol-three PROPERTIES TIMEOUT 120)
# N01's short production AcceptBlock/#13/RootDb cut uses C04's exact PQ
# seq0→seq1 fixture, but runs as a separate CTest from C04's 60-second
# finality-retention control.
add_test(NAME test-n5-accept-block COMMAND test-c04-real-state-proof --n5-accept
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# One verified FinalCert passes through the real Simplex Pool, StateResolver,
# BlockAccepter and Manager/RootDb, then both DB roots are cold-read.
add_test(NAME test-n5-joined-finalcert COMMAND test-c04-real-state-proof --n5-joined
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N02 controlled write-after cut: stop with only Pool's production FinalCert
# journal, cold restart the same session via Db/Pool bootstrap, then cold-read
# the recovered Manager proof/state and exact finalized marker.
add_test(NAME test-n5-cut1-finalcert-recovery COMMAND test-c04-real-state-proof --n5-cut1
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N03 cold-reads #13 after the production signatures write but before the
# separately gated BlockProof write, then resumes from the same FinalCert.
add_test(NAME test-n5-cut2-signatures-recovery COMMAND test-c04-real-state-proof --n5-cut2
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N04 holds the test facade's response after production AcceptBlock has
# written BlockProof, before StateResolver can write its finalized marker.
add_test(NAME test-n5-cut3-proof-recovery COMMAND test-c04-real-state-proof --n5-cut3
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N05 cold-replays the exact journaled FinalCert after its marker and accepted
# BlockProof/state exist; neither AcceptBlock nor the persisted bytes may change.
add_test(NAME test-n5-cut4-finalized-replay COMMAND test-c04-real-state-proof --n5-cut4
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N06 builds a fresh process from only the retained DB/archive roots. The
# expected hashes are comparison metadata, never replacement evidence bytes.
add_test(NAME test-n5-cut5-full-root-rebuild COMMAND test-c04-real-state-proof --n5-cut5
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N07 reads the same persisted PQ BlockProof into a fresh genesis-only
# consumer RootDb and exercises real CheckProof for valid/tampered signatures.
add_test(NAME test-n5-cut6-check-proof COMMAND test-c04-real-state-proof --n5-cut6
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
# N01 continuation: a cold-restored seq1 session accepts a new seq2 FinalCert,
# then a third process reads both DB roots and the monotonic Pool anchor.
add_test(NAME test-n5-cold-continuation COMMAND test-c04-real-state-proof --n5-continue
         ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
tos_test(test-n5-manager-db-fixture ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/c04-pq-genesis.boc)
tos_test(test-pq-launch-cap)
add_dependencies(all-tests test-measurement-contract)
add_test(NAME n6-metric-schema COMMAND test-measurement-contract --filter MetricSchema)
add_test(NAME n6-monotonic-timestamps COMMAND test-measurement-contract --filter MonotonicTimestamps)
add_test(NAME n6-low-cardinality COMMAND test-measurement-contract --filter LowCardinality)
add_test(NAME n6-size-accounting COMMAND test-measurement-contract --filter SizeAccounting)
add_test(NAME n6-instrumentation-byte-equivalence
  COMMAND test-measurement-contract --filter InstrumentationByteEquivalence)
add_test(NAME n6-disabled-instrumentation-cost
  COMMAND test-measurement-contract --filter DisabledTraceIdProviderIsLazy)
if (TARGET tos-adnl-transport)
  # two or more real sidecars on loopback; the red controls are
  # adnl/test-adnl-transport-mutants.py, run by hand (adnl/TRANSPORT.md)
  add_test(NAME test-adnl-transport
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/adnl/test-adnl-transport.py
            --binary $<TARGET_FILE:tos-adnl-transport>)
  set_tests_properties(test-adnl-transport PROPERTIES LABELS "adnl-transport;linux-only" TIMEOUT 600)
endif()
add_test(NAME getter-context-fixture
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/prepare-getter-context.py
          --source ${CMAKE_CURRENT_SOURCE_DIR} --build ${CMAKE_CURRENT_BINARY_DIR})
set_tests_properties(getter-context-fixture PROPERTIES FIXTURES_SETUP getter-context-state TIMEOUT 90)
foreach(context_case context vm libraries liteserver)
  add_test(NAME getter-context-${context_case}
    COMMAND test-get-method-context
      ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
      ${CMAKE_CURRENT_SOURCE_DIR}/doc/evidence/getter-serialization-budget/elector-snapshot
      ${CMAKE_CURRENT_SOURCE_DIR}/tosctl/src/node-control/contracts/tests/fixtures/list_proposals/config-code.boc
      --case ${context_case}
      --baseline ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/data/getter-context-before.tsv)
  set_tests_properties(getter-context-${context_case} PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 60)
endforeach()
# Every C++ getter path against the c7 shape the Rust getter test also checks.
add_test(NAME getter-context-c7-parity
  COMMAND test-get-method-context
    ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
    ${CMAKE_CURRENT_SOURCE_DIR}/doc/evidence/getter-serialization-budget/elector-snapshot
    ${CMAKE_CURRENT_SOURCE_DIR}/tosctl/src/node-control/contracts/tests/fixtures/list_proposals/config-code.boc
    --case c7-parity
    --c7-shape ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/data/getter-c7-shape.tsv)
set_tests_properties(getter-context-c7-parity PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 60)
foreach(core_case executor shutdown limits actor vm context delete)
  add_test(NAME control-getter-${core_case}
    COMMAND test-control-getter ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
      ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/fixtures/control-getter ${core_case})
  set_tests_properties(control-getter-${core_case} PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 90)
endforeach()
add_test(NAME control-getter-budget
  COMMAND test-control-getter-budget ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
    ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/fixtures/control-getter)
set_tests_properties(control-getter-budget PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 180)
foreach(query_case service boundary admission completion)
  add_test(NAME control-getter-query-${query_case}
    COMMAND test-control-getter-query ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
      ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/fixtures/control-getter ${query_case})
  set_tests_properties(control-getter-query-${query_case} PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 120)
endforeach()
add_test(NAME control-getter-transport
  COMMAND test-control-getter-transport ${CMAKE_CURRENT_BINARY_DIR}/getter-context-data/zerostate.boc
    ${CMAKE_CURRENT_SOURCE_DIR}/test/validator/fixtures/control-getter)
set_tests_properties(control-getter-transport PROPERTIES FIXTURES_REQUIRED getter-context-state TIMEOUT 90)
add_dependencies(all-tests test-control-getter-query test-control-getter-transport)
add_dependencies(all-tests test-control-getter test-control-getter-budget)
add_dependencies(all-tests test-get-method-context create-state)

add_test(NAME n6-manifest-completeness
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/measurement-manifest-test.py)
set_tests_properties(n6-manifest-completeness PROPERTIES LABELS "source-guard")
add_test(NAME n6-acceptance-criteria
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/measurement-acceptance-criteria-test.py)
set_tests_properties(n6-acceptance-criteria PROPERTIES LABELS "source-guard")
add_test(NAME n6-threshold-proposal
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-n6-threshold-proposal.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(n6-threshold-proposal PROPERTIES LABELS "source-guard")
add_test(NAME pq-launch-cap-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-launch-cap.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-launch-cap-source PROPERTIES LABELS "source-guard")
add_test(NAME pq-launch-cap-mutations
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/pq-launch-cap-mutations.py)
set_tests_properties(pq-launch-cap-mutations PROPERTIES LABELS "source-guard" RUN_SERIAL TRUE)
add_test(NAME n6-microbench-results
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-n6-microbench-results.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(n6-microbench-results PROPERTIES LABELS "source-guard")
add_test(NAME n6-microbench-smoke
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-n6-microbench-smoke.py
          --binary $<TARGET_FILE:n6-microbench-smoke>
          --baseline ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/n6-microbench-smoke-baseline.json
          --vectors ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/block-signature-carrier-measurements.tsv)
set_tests_properties(n6-microbench-smoke PROPERTIES LABELS "n6-microbench-smoke")
add_test(NAME n6-cluster-runner
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/n6-cluster-runner-test.py)
set_tests_properties(n6-cluster-runner PROPERTIES
  ENVIRONMENT "PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}/test/tostester/src"
  LABELS "source-guard")
add_test(NAME full-node-master-startup
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/full-node-master-startup-test.py
          $<TARGET_FILE:validator-engine>)
set_tests_properties(full-node-master-startup PROPERTIES LABELS "security-findings")
add_test(NAME validator-consensus-cleanup-flags
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/validator-consensus-cleanup-flags-test.py
          $<TARGET_FILE:validator-engine>)
add_test(NAME wallet-quantum-review-sources
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-wallet-quantum-review-sources.py)
set_tests_properties(wallet-quantum-review-sources PROPERTIES LABELS "source-guard")
add_test(NAME wallet-quantum-review-sources-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-wallet-quantum-review-sources.py --self-test)
set_tests_properties(wallet-quantum-review-sources-self-test PROPERTIES LABELS "source-guard")
# What makes a node misbehave for a test stays out of production builds.
add_test(NAME test-switches
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-test-switches.py)
set_tests_properties(test-switches PROPERTIES LABELS "source-guard")
add_test(NAME test-switches-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-test-switches.py --self-test)
set_tests_properties(test-switches-self-test PROPERTIES LABELS "source-guard")
# What the rehearsal of the isolation concludes, also from a log or a counter with a hole in it.
add_test(NAME isolation-evidence
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/test/integration/test_isolation_evidence.py)
set_tests_properties(isolation-evidence PROPERTIES LABELS "source-guard")
# The Python clients may ask a node only what the console client lets through.
add_test(NAME console-queries-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-console-queries.py --self-test)
set_tests_properties(console-queries-source PROPERTIES LABELS "source-guard")
if (NOT TOSLIBJSON_STATIC)
  add_test(NAME console-queries-library
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-console-queries.py
            --library $<TARGET_FILE:toslibjson>)
endif()
# A bin or example that runs contract code must run it on a thread with the
# contract execution stack.
add_test(NAME execution-stack-callers
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-execution-stack-callers.py)
set_tests_properties(execution-stack-callers PROPERTIES LABELS "source-guard")
add_test(NAME execution-stack-callers-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-execution-stack-callers.py --self-test)
set_tests_properties(execution-stack-callers-self-test PROPERTIES LABELS "source-guard")
add_test(NAME varuint-codec-contract
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/executor-parity/test_varuint_codec.py)
set_tests_properties(varuint-codec-contract PROPERTIES LABELS "source-guard")
# Conformance vectors and their reference library (test/conformance/README.md). The
# reference library is linked with GNU ld's --wrap and --exclude-libs, which Apple's
# linker does not offer, so it is built on Linux only.
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_subdirectory(test/conformance)
else()
  message(STATUS "Conformance reference library: skipped (needs GNU ld --wrap; Linux only)")
endif()
add_test(NAME branch-chain-python-ci-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-branch-chain-python-ci.py)
set_tests_properties(branch-chain-python-ci-source PROPERTIES LABELS "source-guard")
add_test(NAME branch-chain-python-ci-source-conditions
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_branch_chain_conditions.py)
set_tests_properties(branch-chain-python-ci-source-conditions PROPERTIES LABELS "source-guard")
add_test(NAME wallet-index-replica-capacity
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_wallet_index_replica_capacity.py)
set_tests_properties(wallet-index-replica-capacity PROPERTIES LABELS "source-guard")
add_test(NAME n6-diagnostic-observations
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-n6-diagnostic-observations.py)
set_tests_properties(n6-diagnostic-observations PROPERTIES LABELS "source-guard")
add_test(NAME n6-skip-vote-semantics
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/audit-n6-skip-vote-semantics.py --self-test)
set_tests_properties(n6-skip-vote-semantics PROPERTIES LABELS "source-guard")
add_test(NAME lite-query-error-response-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-lite-query-error-response.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(lite-query-error-response-source PROPERTIES LABELS "source-guard")
add_test(NAME adnl-query-id-trace-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-adnl-query-id-trace.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(adnl-query-id-trace-source PROPERTIES LABELS "source-guard")
add_test(NAME adnl-query-id-analysis
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/analyze-adnl-query-id-trace.py --self-test)
set_tests_properties(adnl-query-id-analysis PROPERTIES LABELS "source-guard")
add_test(NAME pq-stake-auth-response-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-stake-auth-response.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-stake-auth-response-source PROPERTIES LABELS "source-guard")
add_test(NAME tosctl-pq-stake-builder-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-tosctl-pq-stake-builder.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(tosctl-pq-stake-builder-source PROPERTIES LABELS "source-guard")
add_test(NAME tosctl-election-chain-reads-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-tosctl-election-chain-reads.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(tosctl-election-chain-reads-source PROPERTIES LABELS "source-guard")
# Use-after-move and moved-from-state defects that the shipped compiler happens to
# evaluate correctly, so no behavioural test built with it can go red for them. The
# guard runs clang-tidy over a pinned file list and proves each check reports through
# a positive control first. Registered only where clang-tidy-21 exists; the Lint /
# strict-build job requires it to be registered.
find_program(TOS_CLANG_TIDY_21 clang-tidy-21)
if (TOS_CLANG_TIDY_21)
  add_test(NAME static-use-after-move
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-use-after-move.py
            --source-dir ${CMAKE_CURRENT_SOURCE_DIR} --build-dir ${CMAKE_BINARY_DIR}
            --clang-tidy ${TOS_CLANG_TIDY_21})
  set_tests_properties(static-use-after-move PROPERTIES LABELS "static-analysis" TIMEOUT 1800)
endif()
# The guard's exit-status handling, against a stand-in tool; needs no clang-tidy.
add_test(NAME static-use-after-move-self-test
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_check_use_after_move.py)
set_tests_properties(static-use-after-move-self-test PROPERTIES LABELS "source-guard")
# The pre-PR static analysis gate's fail-closed paths and comparison, against
# stand-in tools; needs neither CodeChecker nor a build.
add_test(NAME static-analysis-gate-self-test
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_static_analysis.py)
set_tests_properties(static-analysis-gate-self-test PROPERTIES LABELS "source-guard")
# Release and deployment supply chain: pinned actions, per-job permissions,
# authenticated build inputs, digest-pinned images, release artifacts bound to
# the tag commit, and authenticated snapshot import.
add_test(NAME workflow-supply-chain-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-workflow-supply-chain.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(workflow-supply-chain-source PROPERTIES LABELS "source-guard")
add_test(NAME workflow-supply-chain-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-workflow-supply-chain.py --self-test)
set_tests_properties(workflow-supply-chain-self-test PROPERTIES LABELS "source-guard")
# Security-remediation mutation runner: every anchor in its table applies exactly
# as reviewed, and the runners report a crashing mutant as a red test.
add_test(NAME security-remediation-mutation-anchors
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test-security-remediation-mutations.py --check-anchors)
set_tests_properties(security-remediation-mutation-anchors PROPERTIES LABELS "source-guard")
add_test(NAME security-remediation-tooling-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test-security-remediation-tooling.py)
set_tests_properties(security-remediation-tooling-self-test PROPERTIES LABELS "source-guard")
add_test(NAME local-token-refusal-fixture
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/token-refusal/test_local_only.py)
set_tests_properties(local-token-refusal-fixture PROPERTIES LABELS "source-guard")
add_test(NAME release-artifacts-binding
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_release_artifacts.py)
set_tests_properties(release-artifacts-binding PROPERTIES LABELS "source-guard")
add_test(NAME image-digest-pinning
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_pin_image_digest.py)
set_tests_properties(image-digest-pinning PROPERTIES LABELS "source-guard")
add_test(NAME llvm-apt-key-pin
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_install_llvm_toolchain.py)
set_tests_properties(llvm-apt-key-pin PROPERTIES LABELS "source-guard")
add_test(NAME snapshot-import-offline
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_import_snapshot.py)
set_tests_properties(snapshot-import-offline PROPERTIES LABELS "source-guard")
add_test(NAME docker-validator-role
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_docker_validator_role.py)
set_tests_properties(docker-validator-role PROPERTIES LABELS "source-guard")
add_test(NAME global-config-init-block-refresh
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_refresh_global_config_init_block.py)
set_tests_properties(global-config-init-block-refresh PROPERTIES LABELS "source-guard")
add_test(NAME dns-pq-vote-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-dns-pq-vote-source.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(dns-pq-vote-source PROPERTIES LABELS "source-guard")
add_test(NAME pq-e2e-initial-validators-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-e2e-initial-validators.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-e2e-initial-validators-source PROPERTIES LABELS "source-guard")
add_test(NAME pq-election-fixture-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-election-fixture-source.py
    ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-election-fixture-source PROPERTIES LABELS "source-guard")
add_test(NAME classical-stake-callers-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-classical-stake-callers.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(classical-stake-callers-source PROPERTIES LABELS "source-guard")
add_test(NAME nominator-pool-pq-route-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-nominator-pool-pq-route.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(nominator-pool-pq-route-source PROPERTIES LABELS "source-guard")
add_test(NAME config-genesis-data-layout-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-config-genesis-data-layout.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(config-genesis-data-layout-source PROPERTIES LABELS "source-guard")
add_test(NAME config-validator-set-parity-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-config-validator-set-parity.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(config-validator-set-parity-source PROPERTIES LABELS "source-guard")
add_test(NAME validator-id-key-hash-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-validator-id-key-hash.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(validator-id-key-hash-source PROPERTIES LABELS "source-guard")
# The stablecoin escrow was removed outright; nothing would notice its return
# except this guard, which looks for its code hashes, artifacts and paths. The
# self-test plants each kind of fingerprint and needs full Git history.
add_test(NAME no-legacy-escrow-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-no-legacy-escrow.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(no-legacy-escrow-source PROPERTIES LABELS "source-guard")
add_test(NAME no-legacy-escrow-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_check_no_legacy_escrow.py)
set_tests_properties(no-legacy-escrow-self-test PROPERTIES LABELS "source-guard")
add_test(NAME n6-scale-sweep-cardinality
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/n6-scale-sweep-cardinality-test.py)
set_tests_properties(n6-scale-sweep-cardinality PROPERTIES
  ENVIRONMENT "PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}/test/tostester/src"
  LABELS "source-guard")
add_test(NAME n6-live-finality-overlay
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run-n6-cluster-gate.sh
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR} live-finality 29400)
add_test(NAME n6-lite-framed-tcp
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run-n6-cluster-gate.sh
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR} lite-framed-tcp 29600)
set_tests_properties(n6-live-finality-overlay n6-lite-framed-tcp PROPERTIES
  LABELS "n6-cluster"
  TIMEOUT 240)
add_test(NAME n6-scale-sweep-minimum-bft
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run-n6-scale-sweep-gate.sh
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}
          ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/n6-scale-profiles/no-simulated-latency.json 29800)
set_tests_properties(n6-scale-sweep-minimum-bft PROPERTIES
  LABELS "n6-scale-sweep"
  TIMEOUT 240)
add_dependencies(all-tests validator-engine lite-client tos-pq-consensus-key)
add_test(NAME finality-evidence-admission-source
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-finality-evidence-admission.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(finality-evidence-admission-source PROPERTIES LABELS "source-guard")
add_test(NAME finality-evidence-admission-marker-mutations
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/finality-evidence-admission-marker-test.py)
set_tests_properties(finality-evidence-admission-marker-mutations PROPERTIES LABELS "source-guard")
add_test(NAME pending-finality-retry-policy-source
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-finality-retry-policy.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pending-finality-retry-policy-source PROPERTIES LABELS "source-guard")
tos_test(test-pq-lite-forward-proof)
tos_test(test-proof-verify ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data)
set(PROOF_VERIFY_REAL ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/data/proof-verify-real)
add_test(NAME test-proof-verify-cli-verified
  COMMAND tos-proof-verify verify --anchor ${PROOF_VERIFY_REAL}/anchor.json
          --request ${PROOF_VERIFY_REAL}/historical-request.json --material ${PROOF_VERIFY_REAL}/historical)
set_tests_properties(test-proof-verify-cli-verified PROPERTIES
  PASS_REGULAR_EXPRESSION "^\\{\"status\":\"verified\",\"interface\":\"tos-proof-verify/1\"")
add_test(NAME test-proof-verify-cli-refused
  COMMAND tos-proof-verify verify --anchor ${PROOF_VERIFY_REAL}/anchor.json
          --request ${PROOF_VERIFY_REAL}/wrong-target-request.json --material ${PROOF_VERIFY_REAL}/historical)
set_tests_properties(test-proof-verify-cli-refused PROPERTIES
  PASS_REGULAR_EXPRESSION "^\\{\"status\":\"refused\".*does not end at the exact target block")
add_dependencies(all-tests tos-proof-verify test-proof-verify-embedded test-proof-acquisition test-proof-readonly-query)
add_library(proof-verify-fs-shim SHARED test/pq-native/proof-verify-fs-shim.cpp)
target_link_libraries(proof-verify-fs-shim PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME test-proof-verify-live-commit
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/proof-verify-live-commit-test.py
          $<TARGET_FILE:tos-proof-verify> $<TARGET_FILE:test-proof-verify> $<TARGET_FILE:proof-verify-fs-shim>)
add_dependencies(all-tests proof-verify-fs-shim)
tos_test(test-adnl-ext-query-closure)
tos_test(test-adnl-ext-query-refusal)
tos_test(test-adnl-ext-output-backpressure)
tos_test(test-adnl-ext-refusal-close)
tos_test(test-adnl-ext-client-identity)
tos_test(test-full-node-master-admission)
tos_test(test-adnl-ext-input-budget)
tos_test(test-quic-admission)
tos_test(test-download-next-blocks-validation)
tos_test(test-download-refusal-answers)
tos_test(test-consensus-retry-backoff)
# Each mode is an explicit argument and prints its own token, so a
# registration that loses or swaps the argument fails.
tos_test(test-bridge-retirement zerostate-destroy)
set_tests_properties(test-bridge-retirement PROPERTIES PASS_REGULAR_EXPRESSION "BRIDGE_RETIREMENT_ZEROSTATE_OK")
add_test(NAME test-bridge-retirement-nonzero COMMAND test-bridge-retirement nonzero-retirement)
set_tests_properties(test-bridge-retirement-nonzero PROPERTIES PASS_REGULAR_EXPRESSION "BRIDGE_RETIREMENT_NONZERO_OK")
tos_test(test-block-accepter)
set_tests_properties(test-block-accepter PROPERTIES PASS_REGULAR_EXPRESSION "BLOCK_ACCEPTER_OK")
tos_test(test-rldp2-refusal-lifetime)
add_test(NAME ext-admission-release-source
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-ext-admission-release.py)
set_tests_properties(ext-admission-release-source PROPERTIES LABELS "source-guard")

tos_test(test-ext-message-pool)
tos_test(test-ext-message-expiry)
tos_test(test-ext-message-manager)
tos_test(test-candidate-broadcast-guard)
tos_test(test-liteserver-shard-client-state)
tos_test(test-ext-message-ingress)
tos_test(test-ext-message-admission-budget)
tos_test(test-msg-envelope)
tos_test(test-rate-limiter)
tos_test(test-full-node-shard-admission)
tos_test(test-config-transition)
tos_test(test-registry-snapshot)
tos_test(test-isolation-policy)
tos_test(test-isolation-mode)
tos_test(test-json-rpc-explorer)
tos_test(test-json-rpc-parse)
tos_test(test-json-rpc-contract)
tos_test(test-json-rpc-storage)
tos_test(test-ro-creator-stats-proof)
# Each acceptance rule of the proof verifier, switched off in turn, must turn exactly its own
# cases red.
# The capacity trial also checks every classification; a small run keeps that check alive.
add_test(NAME ro-capacity-trial-small COMMAND ro-capacity-trial --members 50 --rows 2000 --blocks 2)
foreach(RO_RULE full-block-id reply-mode header-proof data-root allow-equal key-copy branch-first
        metadata pruned-is-error stats-flag stats-tag real-complete row-budget page-bound)
  add_test(NAME test-ro-creator-stats-proof-control-${RO_RULE}
           COMMAND test-ro-creator-stats-proof --control ${RO_RULE})
endforeach()
tos_test(test-account-model-detection)
tos_test(test-json-rpc-source-ip)
tos_test(test-json-rpc-listen-policy)
tos_test(test-json-rpc-signing-payload)
tos_test(test-consensus-db-path)
tos_test(test-liteserver-cache)
set_tests_properties(test-liteserver-cache PROPERTIES ENVIRONMENT TOS_MEMORY_DIAGNOSTICS=1)
tos_test(test-validator-cleanup)
tos_test(test-validator-cleanup-statedb)
tos_test(test-validator-cleanup-worker)
tos_test(test-validator-cleanup-integration)
tos_test(test-startup-catchup-policy)
tos_test(test-startup-catchup-driver)
tos_test(test-startup-catchup-probe)
tos_test(test-startup-catchup-importer)
tos_test(test-archive-prefetch)
tos_test(test-startup-orphan-reconcile)
tos_test(test-node-consensus-membership)
tos_test(test-pq-consensus-key-rotation)
# The production signer, and the binaries built on it, have no way to move the consensus key
# deadline's clock; only the rotation test's signer does. See the script for every check.
if(TARGET validator-engine AND TARGET tos-pq-consensus-key)
  find_program(TOS_NM_EXECUTABLE NAMES llvm-nm-21 llvm-nm nm REQUIRED)
  add_test(NAME pq-signer-no-test-clock
           COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-signer-no-test-clock.py"
                   --nm "${TOS_NM_EXECUTABLE}" --cxx "${CMAKE_CXX_COMPILER}"
                   --source-root "${CMAKE_CURRENT_SOURCE_DIR}"
                   --sysroot "${CMAKE_OSX_SYSROOT}"
                   --production "$<TARGET_FILE:tos_pq_consensus_signer>"
                   --binary "$<TARGET_FILE:validator-engine>"
                   --binary "$<TARGET_FILE:tos-pq-consensus-key>"
                   --test-clock "$<TARGET_FILE:tos_pq_consensus_signer_test_clock>")
endif()
tos_test(test-json-rpc-rate-gate)
tos_test(test-json-rpc-payload-waiter)
# Source-level check: a route added to on_request bypasses the dispatcher's
# per-source budget, and no test of the budget itself can see that.
find_package(Python3 COMPONENTS Interpreter)
if (Python3_Interpreter_FOUND)
  add_test(NAME jsonrpc-route-gating
           COMMAND ${Python3_EXECUTABLE}
                   ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-jsonrpc-route-gating.py)
  set_tests_properties(jsonrpc-route-gating PROPERTIES LABELS "source-guard")
  # The dispatcher method table, the typed error reasons and doc/openapi.yaml
  # must describe the same API.
  add_test(NAME jsonrpc-openapi-spec
           COMMAND ${Python3_EXECUTABLE}
                   ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-jsonrpc-spec.py)
  set_tests_properties(jsonrpc-openapi-spec PROPERTIES LABELS "source-guard")
  # The instrumented request corpus is lenient about every request it sends,
  # so it must fail when the node gave it nothing to exercise. Runs the corpus
  # against local stand-in servers; needs no node. The servers take free
  # loopback ports of their own.
  add_test(NAME jsonrpc-asan-corpus-requirements
           COMMAND ${Python3_EXECUTABLE} -B
                   ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_asan_jsonrpc_corpus.py)
  set_tests_properties(jsonrpc-asan-corpus-requirements PROPERTIES LABELS "source-guard")
  # The real engine binary must refuse to start a write-enabled plaintext
  # JSON-RPC listener on a non-loopback address.
  add_test(NAME json-rpc-startup-refusal
           COMMAND ${Python3_EXECUTABLE}
                   ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-json-rpc-startup-refusal.py
                   --binary $<TARGET_FILE:validator-engine>)
  # The real standalone service must describe itself in getVersion: role
  # gateway, with the build values the engine of the same build prints.
  add_test(NAME rpc-gateway-version
           COMMAND ${Python3_EXECUTABLE}
                   ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-rpc-gateway-version.py
                   --binary $<TARGET_FILE:tos-rpc>
                   --engine $<TARGET_FILE:validator-engine>)
  # The test runs the standalone service, which no other test target builds.
  add_dependencies(all-tests tos-rpc)
endif()
tos_test(test-http-server-limits)
tos_test(test-json-rpc-transport)
tos_test(test-json-rpc-account-capability)
tos_test(test-json-rpc-production)
tos_test(test-json-rpc-node-infos)
tos_test(test-node-build-record)
tos_test(test-node-build-record-send)
tos_test(test-custom-overlay-addresses)
tos_test(test-full-node-build-record-send)
tos_test(test-node-build-record-receive)
tos_test(test-full-node-build-record)
tos_test(test-full-node-downloads)
if (TOS_INTERNAL_ANSWER_FAULT_INJECTION)
  tos_test(test-noted-downloads)
endif()
tos_test(test-rldp-http-tunnel)
tos_test(test-http-listen-address)
tos_test(test-reserved-tcp-port)
set_tests_properties(test-http-listen-address PROPERTIES SKIP_RETURN_CODE 77)
tos_test(test-wallet-message-processor)
tos_test(test-vm-exception-hardening)
tos_test(test-validate-query-rules)
set_tests_properties(test-validate-query-rules PROPERTIES FAIL_REGULAR_EXPRESSION "(^|[^0-9])0 test\\(s\\) passed")
set_property(TEST test-validate-query-rules APPEND PROPERTY LABELS queue-codec)
tos_test(test-celldb-streaming-import)
tos_test(test-celldb-actor-restart --compatibility)
# Run each streaming lifecycle independently on both disk-backed CellDb implementations.
foreach(backend IN ITEMS v1 v2)
  foreach(scenario IN ITEMS
      shared-raw shared-boc adopt-old-shared adopt-diamond wrong-snapshot-root
      restart-import-pins overlapping-import-pins pin-cleanup-read-failure
      pinned-cell-migration ordinary-store-during-rollback)
    set(case_name "test-celldb-${backend}-${scenario}")
    add_test(NAME "${case_name}" COMMAND test-celldb-actor-restart "--${scenario}" "${backend}")
    set_tests_properties("${case_name}" PROPERTIES LABELS celldb-matrix)
  endforeach()
endforeach()
tos_test(test-inmemory-celldb-dec)
tos_test(test-validator-options)
tos_test(test-block-handle-flags)
tos_test(test-keyring-temp-key)
tos_test(test-collator-node-limits)
tos_test(test-rldp2-connection-limits)
tos_test(test-promise-loss-contract)
tos_test(test-json-rpc-handler-guard)
tos_test(test-metrics-label-bound)
tos_test(test-sync-stall-alerts)
tos_test(test-health-collector-completion)
tos_test(test-health-collector-timestamps)
tos_test(test-health-collector-budget)
tos_test(test-health-native-snapshot)
tos_test(test-health-core-registry)
tos_test(test-health-source-policy)
tos_test(test-health-pq-signer)
tos_test(test-rldp2-inbound-transfer-bound)
tos_test(test-rldp2-inbound-budget)
tos_test(test-rldp2-decoder-heap)
tos_test(test-consensus-config-admission)
tos_test(test-weak-ptr-registry)
tos_test(test-wallet-index)
add_test(NAME wallet-index-snapshot-cli
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_wallet_index_snapshot_cli.py
    --binary $<TARGET_FILE:tos-wallet-index-snapshot>)
set_tests_properties(wallet-index-snapshot-cli PROPERTIES LABELS "security-findings" TIMEOUT 180)
add_test(NAME wallet-index-verification-gate
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_wallet_index_verification_gate.py
    --index-binary $<TARGET_FILE:tos-wallet-index> --snapshot-binary $<TARGET_FILE:tos-wallet-index-snapshot>
    --source-fixture-binary $<TARGET_FILE:wallet-index-source-fixture>)
set_tests_properties(wallet-index-verification-gate PROPERTIES LABELS "security-findings" TIMEOUT 300)
add_test(NAME wallet-index-dump-cli
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_wallet_index_dump_cli.py
    --dump-binary $<TARGET_FILE:tos-wallet-index-dump> --snapshot-binary $<TARGET_FILE:tos-wallet-index-snapshot>)
set_tests_properties(wallet-index-dump-cli PROPERTIES LABELS "security-findings" TIMEOUT 120)
tos_test(test-wallet-index-apply)
tos_test(test-wallet-index-source)
# Keep the security fixes exercised before merge, not only by main's full
# CTest pass. The branch workflow also verifies this inventory is complete.
set_tests_properties(
  test-wallet-index
  test-wallet-index-apply
  test-wallet-index-source
  test-candidate-data-cache
  test-shard-block-confirmations
  test-adnl-ext-input-budget
  test-adnl-ext-output-backpressure
  test-adnl-ext-refusal-close
  test-rate-limiter
  test-full-node-shard-admission
  test-full-node-master-admission
  test-rldp2-inbound-budget
  test-rldp2-inbound-transfer-bound
  test-rldp2-decoder-heap
  PROPERTIES LABELS "security-findings")
tos_test(test-quorum)
add_dependencies(all-tests test-quorum-portable)
if(TARGET proof-persisted-fsync-shim)
  add_dependencies(all-tests proof-persisted-fsync-shim)
endif()
tos_test(test-emulator)
tos_test(test-external-credit)
# Keep the fee regressions in the PR selection without running the full emulator suite.
add_test(NAME json-rpc-import-fee
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run-jsonrpc-import-fee-tests.py $<TARGET_FILE:test-emulator>)
set_tests_properties(json-rpc-import-fee PROPERTIES TIMEOUT 120)

tos_test(test-fec)
tos_regression_test(test-tddb)
set_tests_properties(test-tddb PROPERTIES ENVIRONMENT
  "TOS_ROCKSDB_BLOCK_CACHE_SIZE=33554432;TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_SIZE=67108864;TOS_ROCKSDB_CRITICAL_WRITE_BUFFER_ALLOW_STALL=1;TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_SIZE=134217728;TOS_ROCKSDB_GLOBAL_WRITE_BUFFER_ALLOW_STALL=1")
tos_regression_test(test-db)
# Run the compression cases in PR CI without the unrelated database stress tests.
add_test(NAME boc-compression
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/run-boc-compression-tests.py
    --native-binary $<TARGET_FILE:test-db>)
set_tests_properties(boc-compression PROPERTIES TIMEOUT 180)
set_property(TEST boc-compression APPEND PROPERTY LABELS queue-codec)
add_test(NAME benchmark-exclusion-source
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-benchmark-exclusion.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(benchmark-exclusion-source PROPERTIES LABELS "source-guard")
add_test(NAME frozen-boc-toolchain-resolution
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-frozen-boc-toolchain.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(frozen-boc-toolchain-resolution PROPERTIES LABELS "source-guard")
add_test(NAME func-build-include-deps
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-func-build-deps.py)
set_tests_properties(func-build-include-deps PROPERTIES LABELS "source-guard")
add_test(NAME quic-ctest-isolation-source
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-quic-ctest-isolation.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(quic-ctest-isolation-source PROPERTIES LABELS "source-guard")
add_test(NAME validator-session-assembly-source
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-validator-session-assembly.sh ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(validator-session-assembly-source PROPERTIES LABELS "source-guard")
add_test(NAME pq-unsafe-rotation-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-pq-unsafe-rotation.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-unsafe-rotation-source PROPERTIES LABELS "source-guard")
add_test(NAME pq-unsafe-rotation-source-mutations
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/pq-native/pq-unsafe-rotation-source-mutations.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(pq-unsafe-rotation-source-mutations PROPERTIES LABELS "source-guard" RUN_SERIAL TRUE)
add_test(NAME sync-stall-wiring-source
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-sync-stall-wiring.py
          ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(sync-stall-wiring-source PROPERTIES LABELS "source-guard")
add_test(NAME sync-stall-wiring-source-self-test
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-sync-stall-wiring.py
          ${CMAKE_CURRENT_SOURCE_DIR} --self-test)
set_tests_properties(sync-stall-wiring-source-self-test PROPERTIES LABELS "source-guard")
add_test(NAME startup-catchup-loopback-runner
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_startup_catchup_loopback.py)
set_tests_properties(startup-catchup-loopback-runner PROPERTIES LABELS "source-guard")
add_test(NAME regression-fixture-concurrency
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-regression-concurrency.sh
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR})

# Keep cheap source-only policy checks visible on every branch and pull
# request, independently of the native build. Each guard owns its label next
# to its add_test(), so a newly registered guard cannot require a second YAML
# inventory and a branch cannot label a test it does not define.
# regression-fixture-concurrency is intentionally unlabelled: despite its name
# it executes test-fift and test-cells, and therefore requires build artifacts.

# Network-safety regressions. test-quic-sender is a multi-suite binary (it also
# holds large-scale/fairness suites that must not gate every change), so the
# individual safety cases are registered here as filtered CTest entries rather
# than via tos_test(). test-quic-sender fails if a -f filter matches no test, so
# a stale filter name cannot silently gate on zero coverage. The ADNL and
# overlay safety tests are already registered above via tos_test(); they are
# only labelled here. All are tagged "network-safety" so the instrumented
# network-safety workflow can select exactly this set.
add_dependencies(all-tests test-quic-sender)
add_test(NAME quic-test-ports COMMAND test-quic-sender -f QuicTestPorts)
add_test(NAME quic-test-ports-processes
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/net/quic-test-ports.py $<TARGET_FILE:test-quic-sender>)
set_tests_properties(quic-test-ports-processes PROPERTIES TIMEOUT 30)
# Each filtered entry is a distinct process. Give it a disjoint database root
# and a widely separated port range so parallel ctest cannot make one process
# delete another's fixtures or bind its sockets. The ranges also leave room for
# QuicSender::NODE_PORT_OFFSET and every next_port() allocation in each case.
# The binary also locks each block of ports it hands out (see TestPortAllocator),
# so ranges that do meet are skipped by the later process instead of shared.
add_test(NAME quic-inbound-stream-timeout COMMAND test-quic-sender
  -p 21000 -d tmp-dir-test-quic-inbound -f QuicInboundStreamTimeout)
add_test(NAME quic-outbound-query-deadline COMMAND test-quic-sender
  -p 31000 -d tmp-dir-test-quic-outbound -f PartialResponseDoesNotExtendDeadline)
add_test(NAME quic-connection-count-cap COMMAND test-quic-sender
  -p 41000 -d tmp-dir-test-quic-cap -f MaxConnectionsRejectsBeyondCap)
add_test(NAME quic-admission-global-limit COMMAND test-quic-sender
  -p 43000 -d tmp-dir-test-quic-admission-global -f SourcesRefusedByTheGlobalLimitAreNotTracked)
add_test(NAME quic-admission-full-table COMMAND test-quic-sender
  -p 45000 -d tmp-dir-test-quic-admission-table -f AFullSourceTableAdmitsAgainOnceEntriesRefill)
add_test(NAME quic-inbound-budget COMMAND test-quic-sender
  -p 47000 -d tmp-dir-test-quic-inbound-budget -f QuicInboundBudget)
add_test(NAME quic-transport-budget COMMAND test-quic-sender
  -p 49000 -d tmp-dir-test-quic-transport-budget -f QuicTransportBudget)
add_test(NAME quic-source-share COMMAND test-quic-sender
  -p 51000 -d tmp-dir-test-quic-source-share -f QuicSourceShare)
add_test(NAME quic-query-expired-deadline COMMAND test-quic-sender
  -p 53000 -d tmp-dir-test-quic-expired-deadline -f QueryExpiredDeadline)
add_test(NAME quic-expired-waiter-ownership COMMAND test-quic-sender
  -p 55000 -d tmp-dir-test-quic-waiter-ownership -f ExpiredWaiterReleasesOnlyUnstartedConnection)
add_test(NAME quic-connection-waiter-limits COMMAND test-quic-sender
  -p 57000 -d tmp-dir-test-quic-waiter-limits -f ConnectionWaiter)
add_test(NAME quic-connection-id-keyed-hash COMMAND test-quic-sender
  -p 59000 -d tmp-dir-test-quic-cid-hash -f KeyedHashSpreadsIds)
add_test(NAME quic-transport-error-names COMMAND test-quic-sender
  -p 59500 -d tmp-dir-test-quic-error-names -f BlockedOpenReportsTransportErrorName)
add_test(NAME quic-half-open COMMAND test-quic-sender
  -p 61000 -d tmp-dir-test-quic-half-open -f QuicHalfOpen)
add_test(NAME quic-retry-first COMMAND test-quic-sender
  -p 63000 -d tmp-dir-test-quic-retry-first -f QuicRetryFirst)
# Connection-setup regressions on the path the bounded connection wait rewrote: plain queries,
# handshake failure, response deadlines, and restarts of either side. Each entry keeps its ports
# (and their QUIC offset) away from every other entry's range. All of them also run under
# AddressSanitizer in the network-safety job. The restart cases take about two minutes in a release
# build and longer there.
add_test(NAME quic-sender-basic COMMAND test-quic-sender
  -p 3000 -d tmp-dir-test-quic-basic -f Test_QuicSender_BasicQuery)
add_test(NAME quic-sender-wrong-public-key COMMAND test-quic-sender
  -p 5000 -d tmp-dir-test-quic-wrong-key -f WrongPublicKey)
add_test(NAME quic-sender-default-mtu COMMAND test-quic-sender
  -p 15000 -d tmp-dir-test-quic-default-mtu -f DefaultMtuCarriesLargestSimpleBroadcast)
add_test(NAME quic-sender-tls-key-mismatch COMMAND test-quic-sender
  -p 7000 -d tmp-dir-test-quic-tls-mismatch -f TlsKeyMismatchDoesNotPoisonOutboundPath)
add_test(NAME quic-sender-response-timeouts COMMAND test-quic-sender
  -p 9000 -d tmp-dir-test-quic-response-timeouts -f ResponseTimeout)
add_test(NAME quic-sender-response-size-limit COMMAND test-quic-sender
  -p 17000 -d tmp-dir-test-quic-response-size-limit -f ResponseSizeLimitIsNotATimeout)
add_test(NAME quic-sender-refused-query COMMAND test-quic-sender
  -p 19000 -d tmp-dir-test-quic-refused-query -f QuicRefusedQuery)
add_test(NAME quic-sender-restart COMMAND test-quic-sender
  -p 11000 -d tmp-dir-test-quic-restart -f Test_QuicSender_Restart)
add_test(NAME quic-sender-known-peer-address COMMAND test-quic-sender
  -p 35000 -d tmp-dir-test-quic-known-peer-address -f KnownPeerAddress)
add_test(NAME quic-sender-dial-backoff COMMAND test-quic-sender
  -p 13000 -d tmp-dir-test-quic-dial-backoff -f DialBackoff)
add_test(NAME quic-sender-dialed-addresses COMMAND test-quic-sender
  -p 13500 -d tmp-dir-test-quic-dialed-addresses -f DialedAddresses)
add_test(NAME quic-ip-allowlist COMMAND test-quic-sender
  -p 39000 -d tmp-dir-test-quic-ip-allowlist -f QuicIpAllowlist)
# The admission limits hold for listed addresses too: the same cases again with an allowlist in force.
add_test(NAME quic-half-open-allowlist COMMAND test-quic-sender
  -p 39500 -d tmp-dir-test-quic-half-open-allowlist --with-allowlist -f QuicHalfOpen)
add_test(NAME quic-retry-first-allowlist COMMAND test-quic-sender
  -p 23000 -d tmp-dir-test-quic-retry-first-allowlist --with-allowlist -f QuicRetryFirst)
add_test(NAME quic-source-share-allowlist COMMAND test-quic-sender
  -p 25000 -d tmp-dir-test-quic-source-share-allowlist --with-allowlist -f QuicSourceShare)
add_test(NAME quic-dial COMMAND test-quic-sender
  -p 27000 -d tmp-dir-test-quic-dial -f Test_QuicDial_)
add_test(NAME quic-replace COMMAND test-quic-sender
  -p 29000 -d tmp-dir-test-quic-replace -f QuicReplace)
add_test(NAME quic-path-record COMMAND test-quic-sender
  -p 33000 -d tmp-dir-test-quic-path-record -f QuicPathRecord)
set_tests_properties(quic-sender-restart PROPERTIES TIMEOUT 600)
set_tests_properties(
  quic-test-ports
  quic-test-ports-processes
  quic-inbound-stream-timeout
  quic-outbound-query-deadline
  quic-connection-count-cap
  quic-admission-global-limit
  quic-admission-full-table
  quic-inbound-budget
  quic-transport-budget
  quic-source-share
  quic-query-expired-deadline
  quic-expired-waiter-ownership
  quic-connection-waiter-limits
  quic-connection-id-keyed-hash
  quic-transport-error-names
  quic-half-open
  quic-retry-first
  quic-sender-basic
  quic-sender-known-peer-address
  quic-sender-wrong-public-key
  quic-sender-default-mtu
  quic-sender-tls-key-mismatch
  quic-sender-response-timeouts
  quic-sender-response-size-limit
  quic-sender-refused-query
  quic-sender-restart
  quic-sender-dial-backoff
  quic-sender-dialed-addresses
  quic-ip-allowlist
  quic-half-open-allowlist
  quic-retry-first-allowlist
  quic-source-share-allowlist
  quic-dial
  quic-replace
  quic-path-record
  test-download-refusal-answers
  test-adnl-peer-pair-cap
  test-adnl-peer-pair-hardening
  test-adnl-network-manager
  test-quic-endpoints
  test-transport-isolation
  test-registry-snapshot
  test-isolation-policy
  test-isolation-mode
  test-overlay-broadcast-capacity
  test-overlay-simple-broadcast-entry
  test-overlay-instances
  test-overlay-peer-cleanup
  test-overlay-returning-peers
  test-relay-externals
  test-http-server-limits
  test-json-rpc-transport
  test-node-build-record
  test-node-build-record-send
  test-custom-overlay-addresses
  test-full-node-build-record-send
  test-node-build-record-receive
  test-full-node-build-record
  test-full-node-downloads
  test-rldp-http-tunnel
  PROPERTIES LABELS "network-safety")
set_property(TEST test-adnl-ext-output-backpressure test-adnl-ext-refusal-close test-full-node-shard-admission
             APPEND PROPERTY LABELS "network-safety")

add_subdirectory(test)
endif()
#END internal

if (NOT TOS_ONLY_TOSLIB AND NOT USE_EMSCRIPTEN AND NOT EMSCRIPTEN)
  add_executable(test-security-boundaries test/test-td-main.cpp test/test-security-boundaries.cpp
    blockchain-explorer/blockchain-explorer-http.cpp)
  target_link_libraries(test-security-boundaries PRIVATE toshttp adnl tdutils lite-client-common)
  tos_test(test-security-boundaries)

  set_tests_properties(test-security-boundaries PROPERTIES LABELS "security-findings")

  # ConfigParam 43 outbound queue limits through the real parser, and the
  # deferral, rejection and merge rules the collator and validator share.
  add_executable(test-out-msg-queue-limits test/test-td-main.cpp test/test-out-msg-queue-limits.cpp)
  target_include_directories(test-out-msg-queue-limits PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto ${CMAKE_CURRENT_SOURCE_DIR}/common)
  target_link_libraries(test-out-msg-queue-limits PRIVATE tos_validator validator-common validator-db tos_block tos_crypto tdutils)
  tos_test(test-out-msg-queue-limits)
  set_tests_properties(test-out-msg-queue-limits PROPERTIES FAIL_REGULAR_EXPRESSION "(^|[^0-9])0 test\\(s\\) passed")
  set_property(TEST test-out-msg-queue-limits APPEND PROPERTY LABELS queue-codec)

  add_executable(test-archive-prune test/test-archive-prune.cpp)
  target_include_directories(test-archive-prune PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/crypto)
  target_link_libraries(test-archive-prune PRIVATE validator full-node tos_block tos_crypto tos_mldsa44 tos_pq_consensus_signer tos_pq_consensus tl_lite_api tl_api tdactor tdutils tddb validator-common)
  target_compile_definitions(test-archive-prune PRIVATE MLD_CONFIG_FILE="consensus-signer-config.h")
  add_dependencies(all-tests test-archive-prune)
  add_test(NAME archive-prune COMMAND test-archive-prune)
  add_test(NAME archive-prune-held-reader-shutdown COMMAND test-archive-prune --held-reader-shutdown)
  add_test(NAME archive-reader-open-failures COMMAND test-archive-prune --reader-open-failures)
  add_test(NAME archive-prune-add-block-writer-closed COMMAND test-archive-prune --add-block-writer-closed)
  add_test(NAME archive-prune-add-block-choose-package-failure
    COMMAND test-archive-prune --add-block-choose-package-failure)
  set_tests_properties(archive-prune archive-prune-held-reader-shutdown archive-reader-open-failures
    archive-prune-add-block-writer-closed archive-prune-add-block-choose-package-failure PROPERTIES TIMEOUT 90)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Counts fsync calls under a path prefix (LD_PRELOAD); test-only, built
    # through all-tests or by name.
    add_library(test-fsync-count-shim SHARED EXCLUDE_FROM_ALL test/validator/fsync-count-shim.c)
    target_link_libraries(test-fsync-count-shim PRIVATE ${CMAKE_DL_LIBS})
    add_dependencies(all-tests test-fsync-count-shim)
    add_dependencies(test-archive-prune test-fsync-count-shim)
    target_link_libraries(test-archive-prune PRIVATE ${CMAKE_DL_LIBS})
    add_test(NAME archive-reader-no-package-sync COMMAND test-archive-prune --reader-package-sync)
    add_test(NAME archive-reader-no-package-repair COMMAND test-archive-prune --reader-package-repair)
    add_test(NAME archive-reader-no-node-writes COMMAND test-archive-prune --reader-write-guards)
    add_test(NAME archive-slice-reopen COMMAND test-archive-prune --slice-reopen)
    set_tests_properties(archive-reader-no-package-sync archive-reader-no-package-repair archive-reader-no-node-writes
      archive-slice-reopen
      PROPERTIES TIMEOUT 90 ENVIRONMENT "LD_PRELOAD=$<TARGET_FILE:test-fsync-count-shim>")
  endif()
endif()

# Rust and native generators consume the same authoritative schema set.
add_test(NAME tl-single-source COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-tl-single-source.py ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME tl-single-source-self-test COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-tl-single-source.py ${CMAKE_CURRENT_SOURCE_DIR} --self-test)
set_tests_properties(tl-single-source tl-single-source-self-test PROPERTIES LABELS "source-guard")

add_executable(test-tl-cli-fixtures test/tl-cli/fixtures.cpp)
target_include_directories(test-tl-cli-fixtures PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test-tl-cli-fixtures PRIVATE tl_api tl_lite_api tl_toslib_api tdutils)
add_test(NAME test-tl-cli-fixtures COMMAND test-tl-cli-fixtures --verify ${CMAKE_CURRENT_SOURCE_DIR}/test/tl-cli/fixtures.tsv)

# Tests a macOS development build cannot run, by reason. They stay registered
# and run unchanged on Linux; on macOS,
# `ctest -LE "linux-only|loopback-aliases|gnu-tools|macos-known-failure"` leaves them out
# (BUILD.md, macOS Development Build).
#   linux-only:       the harness reads /proc, uses LD_PRELOAD, or drives a Linux
#                     container entrypoint.
#   loopback-aliases: binds sources such as 127.0.0.2, which Linux routes on lo and
#                     macOS only after `ifconfig lo0 alias`.
#   gnu-tools:        needs GNU grep (-P) or flock(1).
# They are registered only in a full build; a toslib-only build (which every
# WebAssembly and Android build is) has none of them to label.
if (NOT TOS_ONLY_TOSLIB)
  foreach(_t wallet-index-replica-capacity startup-catchup-loopback-runner test-proof-verify-live-commit
             snapshot-import-offline docker-validator-role)
    set_property(TEST ${_t} APPEND PROPERTY LABELS "linux-only")
  endforeach()
  foreach(_t test-json-rpc-transport quic-admission-global-limit quic-admission-full-table quic-retry-first
             test-adnl-ext-input-budget)
    set_property(TEST ${_t} APPEND PROPERTY LABELS "loopback-aliases")
  endforeach()
  foreach(_t pending-finality-retry-policy-source n6-live-finality-overlay n6-lite-framed-tcp n6-scale-sweep-minimum-bft)
    set_property(TEST ${_t} APPEND PROPERTY LABELS "gnu-tools")
  endforeach()
  # Tests whose preconditions do not hold on macOS: loopback socket buffers cannot
  # be pinned as small as the slow-reader case needs, and the heap budget is
  # calibrated against glibc's allocator. They run unchanged on Linux.
  if(APPLE)
    foreach(_t test-http-server-limits test-rldp2-decoder-heap)
      set_property(TEST ${_t} APPEND PROPERTY LABELS "macos-known-failure")
    endforeach()
  endif()
endif()
