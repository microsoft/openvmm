# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# CMake toolchain for cross compiling to aarch64-pc-windows-msvc from WSL2.

set(WINDOWS_CROSS_ARCH aarch64)
set(CMAKE_SYSTEM_PROCESSOR ARM64)
include("${CMAKE_CURRENT_LIST_DIR}/toolchain.cmake")
