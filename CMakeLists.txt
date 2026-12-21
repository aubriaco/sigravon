cmake_minimum_required(VERSION 3.22)

project(blockchain LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BUILD_SHARED_LIBS "Build shared libraries" ON)

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

# Library sources, excluding the application entry point.
file(GLOB LIB_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/blockchain/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/blockchain/storage/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/blockchain/net/*.cpp"
)

# Produces libblockchain.so or libblockchain.a.
add_library(blockchain_lib ${LIB_SOURCES})
target_compile_definitions(blockchain_lib PRIVATE BLOCKCHAIN_BUILDING_LIBRARY)

set_target_properties(blockchain_lib PROPERTIES
    OUTPUT_NAME blockchain
)

target_include_directories(blockchain_lib PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(blockchain_lib PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

# Application.
file(GLOB APP_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
)

add_executable(blockchain ${APP_SOURCES})
target_link_libraries(blockchain PRIVATE blockchain_lib)

# Regression tests.
include(CTest)

if(BUILD_TESTING)
    add_executable(blockchain_regression
        tests/regression.cpp
    )

    target_link_libraries(blockchain_regression PRIVATE
        blockchain_lib
    )

    add_executable(blockchain_trusted_signers tests/trusted_signers.cpp)
    target_link_libraries(blockchain_trusted_signers PRIVATE blockchain_lib)
    add_test(NAME blockchain_trusted_signers COMMAND blockchain_trusted_signers)

    add_executable(blockchain_signed_data tests/signed_data.cpp)
    target_link_libraries(blockchain_signed_data PRIVATE blockchain_lib)
    add_test(NAME blockchain_signed_data COMMAND blockchain_signed_data)

    add_executable(blockchain_c_interop tests/c_interop.cpp)
    target_link_libraries(blockchain_c_interop PRIVATE blockchain_lib)
    add_test(NAME blockchain_c_interop COMMAND blockchain_c_interop)

    add_test(
        NAME blockchain_regression
        COMMAND blockchain_regression
    )
endif()


include(GNUInstallDirs)

install(TARGETS blockchain blockchain_lib
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/src/blockchain"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING
        PATTERN "*.h"
        PATTERN "*.hpp"
)

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/dotnet/"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/blockchain/dotnet
    PATTERN "bin" EXCLUDE PATTERN "obj" EXCLUDE
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/SIGNED_DATA.md"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/blockchain
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/TRUSTED_SIGNERS.md"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/blockchain
)
