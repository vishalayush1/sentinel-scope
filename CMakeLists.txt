cmake_minimum_required(VERSION 3.14)
project(sentinel_scope VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(sentinel_core STATIC
    src/hash.cpp
    src/entropy.cpp
    src/magic.cpp
    src/pe_parser.cpp
    src/strings_ioc.cpp
    src/report.cpp
)

target_include_directories(sentinel_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(sentinel_core PRIVATE /W4 /EHsc)
else()
    target_compile_options(sentinel_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(sentinel-scope src/main.cpp)
target_link_libraries(sentinel-scope PRIVATE sentinel_core)

enable_testing()
add_executable(sentinel_tests tests/test_main.cpp)
target_link_libraries(sentinel_tests PRIVATE sentinel_core)
add_test(NAME sentinel_unit_tests COMMAND sentinel_tests)
