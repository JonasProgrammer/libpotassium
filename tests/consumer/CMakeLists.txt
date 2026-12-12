# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

cmake_minimum_required(VERSION 4.5)
project(consumer LANGUAGES CXX)

if (CONSUMER_MODE STREQUAL "subdirectory")
    add_subdirectory(../.. libpotassium)
elseif (CONSUMER_MODE STREQUAL "fetch")
    include(FetchContent)
    FetchContent_Declare(libpotassium SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../..")
    FetchContent_MakeAvailable(libpotassium)
else ()
    find_package(libpotassium ${CONSUMER_VERSION} CONFIG REQUIRED COMPONENTS ${CONSUMER_COMPONENTS})
endif ()

foreach (name IN ITEMS core interop noise)
    add_executable(${name} ${name}.cpp)
endforeach ()
target_link_libraries(core PRIVATE potassium::potassium)
target_link_libraries(interop PRIVATE potassium::sodium)
target_link_libraries(noise PRIVATE potassium::noise)
