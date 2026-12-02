# Included right after project(fpm) via CMAKE_PROJECT_fpm_INCLUDE by mayhem/build.sh (test build only).
# Upstream pins CXX_STANDARD 11, but tests/from.cpp uses C++14 digit separators (1'000), which
# clang rejects in C++11 mode. Map the "C++11" standard flag to C++14 so the suite compiles
# without editing upstream files.
set(CMAKE_CXX11_STANDARD_COMPILE_OPTION "-std=c++14")
set(CMAKE_CXX11_EXTENSION_COMPILE_OPTION "-std=gnu++14")
