cmake_minimum_required(VERSION 3.22)
## Use the variable PROJECT_NAME for changing the target name
set( PROJECT_NAME "blockchain" )

## Set our project name
project(${PROJECT_NAME})
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

## Use all the *.cpp files we found under this folder for the project
FILE(GLOB SRCS "${CMAKE_CURRENT_LIST_DIR}/src/blockchain/*.cpp"
                "${CMAKE_CURRENT_LIST_DIR}/src/blockchain/storage/*.cpp"
                "${CMAKE_CURRENT_LIST_DIR}/src/blockchain/net/*.cpp"
                "${CMAKE_CURRENT_LIST_DIR}/src/*.cpp")

## Define the executable
add_executable(${PROJECT_NAME} ${SRCS})

target_link_libraries(${PROJECT_NAME} ssl crypto pthread)


include(CTest)
if(BUILD_TESTING)
    set(TEST_SRCS ${SRCS})
    list(REMOVE_ITEM TEST_SRCS "${CMAKE_CURRENT_LIST_DIR}/src/main.cpp")
    add_executable(blockchain_regression tests/regression.cpp ${TEST_SRCS})
    target_link_libraries(blockchain_regression ssl crypto pthread)
    add_test(NAME blockchain_regression COMMAND blockchain_regression)
endif()
