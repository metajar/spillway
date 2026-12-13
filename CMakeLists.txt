# SPDX-License-Identifier: Apache-2.0
# Based on FastACL-Community — Copyright (c) 2026 FastNetMon (fastnetmon.com)
# Modified for Spillway: renamed CMake project to spillway.

cmake_minimum_required(VERSION 3.16)

project(spillway)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

find_package(VPP REQUIRED)

include_directories(${CMAKE_SOURCE_DIR}/src/plugins)

add_subdirectory(src/plugins/fastacl)
