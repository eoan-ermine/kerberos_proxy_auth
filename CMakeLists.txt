cmake_minimum_required(VERSION 3.15)

project(kerberos_proxy_auth
    VERSION 1.0.0
    DESCRIPTION "Header-only Kerberos HTTP Proxy Authentication library"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)

if(PKG_CONFIG_FOUND)
    pkg_check_modules(KRB5 REQUIRED krb5-gssapi)
endif()

find_package(OpenSSL REQUIRED)

add_library(kerberos_proxy_auth INTERFACE)

target_include_directories(kerberos_proxy_auth INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(kerberos_proxy_auth INTERFACE
    ${KRB5_LIBRARIES}
    OpenSSL::SSL
    OpenSSL::Crypto
)

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.hpp" PATTERN "*.h"
)

set(export_name "kerberos_proxy_authTargets")

install(TARGETS kerberos_proxy_auth
    EXPORT ${export_name}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(EXPORT ${export_name}
    FILE kerberos_proxy_authTargets.cmake
    NAMESPACE kerberos_proxy_auth::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/kerberos_proxy_auth
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/kerberos_proxy_authConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_authConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/kerberos_proxy_auth
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_authConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY AnyNewerVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_authConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_authConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/kerberos_proxy_auth
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/kerberos_proxy_auth.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_auth.pc"
    @ONLY
)

install(FILES "${CMAKE_CURRENT_BINARY_DIR}/kerberos_proxy_auth.pc"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)