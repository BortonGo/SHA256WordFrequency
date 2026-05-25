cmake_minimum_required(VERSION 3.20)

project(SHA256WordFrequency
    VERSION 1.0.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(sha256_word_frequency
    src/main.cpp
)

target_include_directories(sha256_word_frequency
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(sha256_word_frequency PRIVATE cxx_std_23)

if (MSVC)
    target_compile_options(sha256_word_frequency PRIVATE /W4 /permissive-)
else()
    target_compile_options(sha256_word_frequency PRIVATE -Wall -Wextra -Wpedantic)
    target_link_options(sha256_word_frequency PRIVATE -static -static-libgcc -static-libstdc++)
endif()
