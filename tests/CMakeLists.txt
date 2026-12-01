# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

# include CTest if not already included
if (NOT LIBPOTASSIUM_CTEST_INCLUDED)
    include(CTest)
endif ()

foreach (topic IN LISTS LIBPOTASSIUM_EXAMPLE_TOPICS)
    add_test(NAME potassium.example.${topic} COMMAND potassium_example_${topic})
endforeach ()

find_package(Catch2 3 REQUIRED)
add_executable(potassium_tests
        # entrypoint
        main.cpp
        # case files
        aead.cpp
        auth.cpp
        base.cpp
        box.cpp
        hash.cpp
        hash_interop.cpp
        kem.cpp
        key_traits.cpp
        memory.cpp
        scram_sha256.cpp
        scram_sha256_exchange.cpp
        secretbox.cpp
        secretstream.cpp
        sign.cpp
)
target_sources(potassium_tests PRIVATE FILE_SET CXX_MODULES FILES nacl_vector.cpp)
target_link_libraries(potassium_tests PRIVATE potassium Catch2::Catch2)

include(Catch)
catch_discover_tests(potassium_tests TEST_PREFIX "potassium.")

add_executable(potassium_noise_tests main.cpp noise.cpp noise_primitives.cpp)
target_sources(potassium_noise_tests PRIVATE FILE_SET CXX_MODULES FILES noise_vectors.cpp)
target_link_libraries(potassium_noise_tests PRIVATE potassium_noise Catch2::Catch2)
catch_discover_tests(potassium_noise_tests TEST_PREFIX "potassium.noise.")

if (NOT BUILD_SHARED_LIBS AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
    add_executable(potassium_noise_allocation_tests main.cpp noise_allocation.cpp)
    target_link_libraries(potassium_noise_allocation_tests PRIVATE potassium_noise Catch2::Catch2)
    target_link_options(potassium_noise_allocation_tests PRIVATE "LINKER:--wrap=sodium_malloc" "LINKER:--wrap=sodium_allocarray")
    catch_discover_tests(potassium_noise_allocation_tests TEST_PREFIX "potassium.noise.")
endif ()
