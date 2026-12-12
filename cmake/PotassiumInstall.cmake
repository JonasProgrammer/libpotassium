# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/libpotassium")
set(module_dir "${CMAKE_INSTALL_INCLUDEDIR}/potassium/modules")
install(TARGETS potassium potassium_sodium EXPORT libpotassiumTargets
        FILE_SET CXX_MODULES DESTINATION "${module_dir}"
        FILE_SET generated_modules DESTINATION "${module_dir}")
install(TARGETS potassium_noise EXPORT libpotassiumTargets
        FILE_SET CXX_MODULES DESTINATION "${module_dir}/contrib/noise")
install(EXPORT libpotassiumTargets
        NAMESPACE potassium::
        DESTINATION "${package_dir}"
        CXX_MODULES_DIRECTORY cxx-modules)

configure_package_config_file(cmake/libpotassiumConfig.cmake.in
        "${CMAKE_CURRENT_BINARY_DIR}/libpotassiumConfig.cmake"
        INSTALL_DESTINATION "${package_dir}")
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/libpotassiumConfigVersion.cmake"
        COMPATIBILITY ExactVersion)
install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/libpotassiumConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/libpotassiumConfigVersion.cmake"
        cmake/PotassiumDependencies.cmake
        DESTINATION "${package_dir}")
