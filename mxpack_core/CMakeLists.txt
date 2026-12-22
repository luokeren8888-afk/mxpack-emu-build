cmake_minimum_required(VERSION 3.20)
project(mxpack_core LANGUAGES C CXX)

option(MXPACK_BUILD_SELFTEST "Build standalone mxpack_selftest executable" OFF)

include(FetchContent)

# 1. MbedTLS 3.6.3 LTS (AES-256-GCM with AES-NI / ARMv8 Crypto, SHA-256, HKDF)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    mbedtls
    GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
    GIT_TAG mbedtls-3.6.3
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(mbedtls)

# 2. orlp/ed25519 (pure portable C, verify-only subset — zero OS RNG dependency)
FetchContent_Declare(
    orlp_ed25519
    GIT_REPOSITORY https://github.com/orlp/ed25519.git
    GIT_TAG master
    GIT_SHALLOW TRUE
)
FetchContent_Populate(orlp_ed25519)

add_library(mxpack_ed25519 STATIC
    "${orlp_ed25519_SOURCE_DIR}/src/fe.c"
    "${orlp_ed25519_SOURCE_DIR}/src/ge.c"
    "${orlp_ed25519_SOURCE_DIR}/src/sc.c"
    "${orlp_ed25519_SOURCE_DIR}/src/sha512.c"
    "${orlp_ed25519_SOURCE_DIR}/src/verify.c"
)
target_include_directories(mxpack_ed25519 PUBLIC "${orlp_ed25519_SOURCE_DIR}/src")
if(MSVC)
    target_compile_options(mxpack_ed25519 PRIVATE /W0)
else()
    target_compile_options(mxpack_ed25519 PRIVATE -w)
endif()
set_target_properties(mxpack_ed25519 PROPERTIES POSITION_INDEPENDENT_CODE ON)

# 3. mxpack_core static library (zero OpenSSL dependency)
add_library(mxpack_core STATIC
    mxpack_reader.cpp
    mxpack_platform.cpp
)
target_compile_features(mxpack_core PUBLIC cxx_std_17)
target_include_directories(mxpack_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(mxpack_core PRIVATE mbedcrypto mxpack_ed25519)
set_target_properties(mxpack_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(WIN32)
    target_compile_definitions(mxpack_core PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(mxpack_core PRIVATE advapi32)
elseif(ANDROID)
    target_link_libraries(mxpack_core PRIVATE log)
endif()

if(MXPACK_BUILD_SELFTEST)
    add_executable(mxpack_selftest mxpack_selftest.cpp)
    target_compile_features(mxpack_selftest PRIVATE cxx_std_17)
    target_link_libraries(mxpack_selftest PRIVATE mxpack_core)
endif()
