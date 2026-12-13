set(SRC_TEST_MAIN "${CMAKE_CURRENT_LIST_DIR}/../../main.cpp")

add_executable(potassium_noise_tests "${SRC_TEST_MAIN}" noise.cpp noise_primitives.cpp)
target_sources(potassium_noise_tests PRIVATE FILE_SET CXX_MODULES FILES noise_vectors.cpp)
target_link_libraries(potassium_noise_tests PRIVATE potassium::noise Catch2::Catch2)
catch_discover_tests(potassium_noise_tests TEST_PREFIX "potassium.noise.")

if (NOT BUILD_SHARED_LIBS AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
    add_executable(potassium_noise_allocation_tests "${SRC_TEST_MAIN}" noise_allocation.cpp)
    target_link_libraries(potassium_noise_allocation_tests PRIVATE potassium::noise Catch2::Catch2)
    target_link_options(potassium_noise_allocation_tests PRIVATE "LINKER:--wrap=sodium_malloc" "LINKER:--wrap=sodium_allocarray")
    catch_discover_tests(potassium_noise_allocation_tests TEST_PREFIX "potassium.noise.")
endif ()
