# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

add_library(potassium_noise)
add_library(potassium::noise ALIAS potassium_noise)
set_target_properties(potassium_noise PROPERTIES EXPORT_NAME noise)
target_compile_features(potassium_noise PUBLIC cxx_std_26)
target_sources(potassium_noise PUBLIC FILE_SET CXX_MODULES FILES
        noise.cpp
        patterns.cpp
        providers.cpp
        transport.cpp
        handshake.cpp
)
target_link_libraries(potassium_noise PUBLIC potassium)
