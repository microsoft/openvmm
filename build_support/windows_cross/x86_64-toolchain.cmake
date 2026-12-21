# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# CMake toolchain for cross compiling to x86_64-pc-windows-msvc from WSL2.

set(WINDOWS_CROSS_ARCH x86_64)
set(CMAKE_SYSTEM_PROCESSOR AMD64)
include("${CMAKE_CURRENT_LIST_DIR}/toolchain.cmake")
