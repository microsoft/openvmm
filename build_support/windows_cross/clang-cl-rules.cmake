# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Projects such as the TCG TPM reference implementation enable MSVC's
# `/Wall /WX`, which clang-cl treats as `-Weverything -Werror`. Disable
# warnings after each target's own flags so clang-specific diagnostics don't
# fail builds that are clean under MSVC.
foreach(lang C CXX)
    string(REPLACE "<FLAGS>" "<FLAGS> -w" CMAKE_${lang}_COMPILE_OBJECT "${CMAKE_${lang}_COMPILE_OBJECT}")
endforeach()
