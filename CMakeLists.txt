cmake_minimum_required(VERSION 3.16)
project(nfs_server C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Framework HTTP/WebSocket (cws), vendorizado en third_party/cws.
add_subdirectory(third_party/cws)

# Criptografía GOST (Streebog, 28147-89, 34.10-2012) usada por auth/JWT.
set(GOST_BUILD_TESTS    OFF CACHE BOOL "" FORCE)
set(GOST_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/c_gost_encryption)

find_package(ODBC REQUIRED)
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# Todo .c bajo src/ y core/ (los módulos nuevos se agregan solos).
file(GLOB_RECURSE APP_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/core/*.c")

add_executable(nfs_server ${APP_SOURCES})
target_link_libraries(nfs_server PRIVATE cws ODBC::ODBC gost::gost
    CURL::libcurl Threads::Threads OpenSSL::Crypto)

# Generador de tablas hash para cfg_getenv (scripts/gen_env_hashes.sh).
add_executable(hashgen EXCLUDE_FROM_ALL scripts/hashgen.c core/hash_table.c)
target_include_directories(hashgen PRIVATE core)
target_include_directories(nfs_server PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/core)
set_target_properties(nfs_server PROPERTIES
    OUTPUT_NAME nfs_server
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
