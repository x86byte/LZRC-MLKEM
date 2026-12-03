cmake_minimum_required(VERSION 3.25)

project(lzrc_mlkem_delivery_examples LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(LZRC_MLKEM_DIR "" CACHE PATH "Path to a local checkout of BinaryHardening/LZRC-MLKEM")

if(LZRC_MLKEM_DIR)
    set(LZRC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(LZRC_BUILD_CLI OFF CACHE BOOL "" FORCE)
    set(LZRC_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    add_subdirectory("${LZRC_MLKEM_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/lzrc-mlkem")
    set(LZRC_TARGET lzrc_mlkem_static)
else()
    find_package(lzrc-mlkem REQUIRED)
    set(LZRC_TARGET lzrc::lzrc_mlkem_static)
endif()

add_executable(software_protection_demo software_protection_demo.cpp)
target_link_libraries(software_protection_demo PRIVATE ${LZRC_TARGET})
