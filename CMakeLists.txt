# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

cmake_minimum_required(VERSION 4.5)
project(libpotassium LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES ON)

if (TARGET potassium::potassium OR TARGET potassium::sodium)
    message(FATAL_ERROR "Another libpotassium instance is already available")
endif ()

set(_potassium_tests_default OFF)
if (PROJECT_IS_TOP_LEVEL)
    include(CTest)
    set(_potassium_tests_default "${BUILD_TESTING}")
endif ()
option(LIBPOTASSIUM_BUILD_TESTS "Enable tests" "${_potassium_tests_default}")
option(LIBPOTASSIUM_BUILD_EXAMPLES "Enable the examples" "${PROJECT_IS_TOP_LEVEL}")
option(LIBPOTASSIUM_BUILD_DOCS "Enable the Doxygen documentation target" OFF)
option(LIBPOTASSIUM_INSTALL "Install the library and CMake package" "${PROJECT_IS_TOP_LEVEL}")
option(LIBPOTASSIUM_HASH_ASSERTS "Enable hash assertions" OFF)

include(cmake/PotassiumDependencies.cmake)
_libpotassium_find_sodium()
if (NOT TARGET libpotassium::sodium_dependency)
    message(FATAL_ERROR "Expected libsodium >= 1.0.22 or a valid LIBPOTASSIUM_SODIUM_TARGET")
endif ()

configure_file(src/base.cpp.in generated/base.cpp @ONLY)

add_library(potassium)
add_library(potassium_sodium INTERFACE)
add_library(potassium::potassium ALIAS potassium)
add_library(potassium::sodium ALIAS potassium_sodium)
set_target_properties(potassium_sodium PROPERTIES EXPORT_NAME sodium)

target_compile_features(potassium PUBLIC cxx_std_26)
target_sources(potassium PUBLIC
        FILE_SET CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
        FILES
        # entry
        src/libpotassium.cpp
        # partitions
        src/aead/aead.cpp
        src/auth/auth.cpp
        src/auth/hmac.cpp
        src/box/box.cpp
        src/contrib/contrib.cpp
        src/contrib/scram_sha256.cpp
        src/core/base64.cpp
        src/core/core_iface.cpp
        src/core/crypto.cpp
        src/core/helpers.cpp
        src/core/hex.cpp
        src/core/memory.cpp
        src/dh/dh.cpp
        src/hash/hash.cpp
        # Imported by public interfaces, but not a supported API.
        src/internal/internal.cpp
        src/kdf/kdf.cpp
        src/kem/kem.cpp
        src/secretbox/secretbox.cpp
        src/secretstream/secretstream.cpp
        src/sign/sign.cpp
        FILE_SET generated_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_BINARY_DIR}/generated"
        FILES "${CMAKE_CURRENT_BINARY_DIR}/generated/base.cpp"
        PRIVATE
        # implementations
        src/aead/aead_impl.cpp
        src/auth/auth_impl.cpp
        src/box/box_impl.cpp
        src/contrib/scram_sha256_exchange.cpp
        src/contrib/scram_sha256_impl.cpp
        src/core/crypto_impl.cpp
        src/core/helpers_impl.cpp
        src/core/memory_impl.cpp
        src/dh/dh_impl.cpp
        src/hash/hash_impl.cpp
        src/kdf/kdf_impl.cpp
        src/kem/kem_impl.cpp
        src/secretbox/secretbox_impl.cpp
        src/secretstream/secretstream_impl.cpp
        src/sign/sign_impl.cpp
)
target_link_libraries(potassium PRIVATE libpotassium::sodium_dependency)
target_link_libraries(potassium_sodium INTERFACE potassium libpotassium::sodium_dependency)
# CMake 4.5 needs a direct dependency to generate imported module BMIs.
set_property(TARGET potassium_sodium PROPERTY INTERFACE_LINK_LIBRARIES_DIRECT potassium::potassium)

add_subdirectory(src/contrib/noise)

if (LIBPOTASSIUM_HASH_ASSERTS)
    target_compile_definitions(potassium PUBLIC POTASSIUM_HASH_ASSERTS)
endif ()

if (LIBPOTASSIUM_BUILD_DOCS)
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/DoxygenSetup.cmake")
endif ()

if (LIBPOTASSIUM_BUILD_EXAMPLES)
    set(_libpotassium_example_topics init core aead auth box hash kem secretbox secretstream sign
            contrib/scram_sha256 contrib/scram_sha256_plus contrib/scram_sha256_cached
    )
    foreach (scoped_topic IN LISTS _libpotassium_example_topics)
        string(REGEX MATCH "[^/]+$" topic "${scoped_topic}")
        message(STATUS "Foo: ${topic} ${scoped_topic}")
        set(_target "potassium_example_${topic}")
        add_executable("${_target}" "examples/${scoped_topic}.cpp")
        target_link_libraries("${_target}" PRIVATE potassium::potassium)
        list(APPEND LIBPOTASSIUM_EXAMPLE_TARGETS "${_target}")
        list(APPEND LIBPOTASSIUM_EXAMPLE_NAMES "${topic}")
        unset(_target)
    endforeach ()
    unset(_libpotassium_example_topics)
endif ()

if (LIBPOTASSIUM_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif ()

if (LIBPOTASSIUM_INSTALL)
    include(cmake/PotassiumInstall.cmake)
endif ()
