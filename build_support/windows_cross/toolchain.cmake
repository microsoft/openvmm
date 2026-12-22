# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# CMake toolchain for cross compiling to Windows MSVC targets from WSL2, using
# the clang-cl based wrappers in this directory. Set WINDOWS_CROSS_ARCH before
# including this file.

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_C_COMPILER "${CMAKE_CURRENT_LIST_DIR}/${WINDOWS_CROSS_ARCH}-clang-cl")
set(CMAKE_CXX_COMPILER "${CMAKE_CURRENT_LIST_DIR}/${WINDOWS_CROSS_ARCH}-clang-cl")
set(CMAKE_AR "${CMAKE_CURRENT_LIST_DIR}/${WINDOWS_CROSS_ARCH}-llvm-lib")
set(CMAKE_LINKER "${CMAKE_CURRENT_LIST_DIR}/${WINDOWS_CROSS_ARCH}-lld-link")
set(CMAKE_RC_COMPILER "${CMAKE_CURRENT_LIST_DIR}/${WINDOWS_CROSS_ARCH}-llvm-rc")

# Linking test executables needs the Windows manifest tool, which isn't
# available here. Building static libraries is enough to validate the compilers.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(CMAKE_USER_MAKE_RULES_OVERRIDE "${CMAKE_CURRENT_LIST_DIR}/clang-cl-rules.cmake")
