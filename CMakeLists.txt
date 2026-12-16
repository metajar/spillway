# SPDX-License-Identifier: Apache-2.0
# Based on FastACL-Community — Copyright (c) 2026 FastNetMon (fastnetmon.com)
# Modified for Spillway: renamed CMake project to spillway.

cmake_minimum_required(VERSION 3.16)

project(spillway)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

find_package(VPP REQUIRED)

include_directories(${CMAKE_SOURCE_DIR}/src/plugins)

# Test-only instrumentation: build the plugin with ASan+UBSan
# so the VPP integration suite can run under the sanitizers. Default OFF; the
# Release build is unchanged.
option(FASTACL_SANITIZE "Build the fastacl plugin with ASan+UBSan (test only)" OFF)
if(FASTACL_SANITIZE)
  # -fno-sanitize=alignment: VPP hands unaligned buffers to the generated
  # API endian code (socket transport) and does not guarantee 4-byte-aligned
  # L3 headers in packet buffers, so alignment UB fires on every message and
  # packet. All other UBSan checks stay enabled.
  add_compile_options(-fsanitize=address,undefined -fno-sanitize=alignment
    -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

add_subdirectory(src/plugins/fastacl)

if(FASTACL_SANITIZE)
  # -fno-omit-frame-pointer must come after the plugin's own -fomit-frame-pointer
  # so sanitizer stack traces are usable.
  target_compile_options(fastacl_plugin PRIVATE -fno-omit-frame-pointer)
endif()
