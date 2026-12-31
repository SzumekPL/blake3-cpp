cmake_minimum_required(VERSION 3.24)
project(blake3_cpp LANGUAGES C CXX)

include(FetchContent)
include(GNUInstallDirs)
FetchContent_Declare(blake3
    GIT_REPOSITORY https://github.com/BLAKE3-team/BLAKE3.git
    GIT_TAG        1.8.9 # .github/upstream-check.sh reads and bumps this line
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none # only downloads; added below, where EXCLUDE_FROM_ALL can be given
)
FetchContent_MakeAvailable(blake3)

# The static library without oneTBB (threads), programs and tests. Which SIMD code it gets is upstream's choice.
# A function, so that these variables of the project around us neither reach BLAKE3 nor change.
function(add_blake3)
    set(BUILD_SHARED_LIBS OFF)
    set(BUILD_TESTING OFF)
    foreach(off USE_TBB FETCH_TBB EXAMPLES TESTING)
        set(BLAKE3_${off} OFF)
    endforeach()
    # EXCLUDE_FROM_ALL also drops BLAKE3's own install rules, which fail in a subproject (libblake3.pc is looked for
    # in the wrong folder): ours below put it where it cannot overwrite a system BLAKE3.
    add_subdirectory(${blake3_SOURCE_DIR}/c ${blake3_BINARY_DIR} EXCLUDE_FROM_ALL)
endfunction()
add_blake3()
set_target_properties(blake3 PROPERTIES
    INTERFACE_COMPILE_FEATURES "" # it asks for C++20, needed only with oneTBB, and would force it on every user
    INTERFACE_INCLUDE_DIRECTORIES
        "$<BUILD_INTERFACE:${blake3_SOURCE_DIR}/c>;$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/blake3_cpp>"
    PUBLIC_HEADER ${blake3_SOURCE_DIR}/c/blake3.h)

# C++17 stand-ins for std::expected and std::span (header-only; the header picks std:: when it can).
# SOURCE_SUBDIR points nowhere on purpose: we only need their headers, not their CMake projects.
FetchContent_Declare(tl_expected
    GIT_REPOSITORY https://github.com/TartanLlama/expected.git
    GIT_TAG        v1.3.1
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_Declare(span_lite
    GIT_REPOSITORY https://github.com/martinmoene/span-lite.git
    GIT_TAG        v0.11.0
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_MakeAvailable(tl_expected span_lite)

add_library(blake3_cpp INTERFACE)
add_library(blake3_cpp::blake3_cpp ALIAS blake3_cpp) # same name as after find_package
target_include_directories(blake3_cpp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${tl_expected_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${span_lite_SOURCE_DIR}/include>
    # blake3_cpp/ first: our blake3.h and stand-ins win over other copies in the same prefix
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/blake3_cpp>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(blake3_cpp INTERFACE blake3)
target_compile_features(blake3_cpp INTERFACE cxx_std_17)

# cmake --install, then find_package(blake3_cpp CONFIG) + blake3_cpp::blake3_cpp.
install(FILES include/blake3.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
# blake3.h, the library and the stand-ins in subdirectories, so they never overwrite another package's copy of the same
# files (a system BLAKE3 installs blake3.h and libblake3.a too).
install(FILES ${tl_expected_SOURCE_DIR}/include/tl/expected.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/blake3_cpp/tl)
install(FILES ${span_lite_SOURCE_DIR}/include/nonstd/span.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/blake3_cpp/nonstd)
install(TARGETS blake3_cpp blake3 EXPORT blake3_cpp-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/blake3_cpp
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/blake3_cpp)
install(EXPORT blake3_cpp-targets NAMESPACE blake3_cpp:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/blake3_cpp)
install(FILES cmake/blake3_cpp-config.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/blake3_cpp)

enable_testing()
add_executable(blake3_test test/blake3_test.cpp)
target_link_libraries(blake3_test PRIVATE blake3_cpp)
add_test(NAME blake3_test COMMAND blake3_test)

# The same test once for every SIMD level of this processor. With BLAKE3_TESTING the file that chooses the level lets
# the test choose; being part of the program, it takes the place of the one in the library.
add_executable(blake3_levels_test test/blake3_test.cpp ${blake3_SOURCE_DIR}/c/blake3_dispatch.c)
target_compile_definitions(blake3_levels_test PRIVATE BLAKE3_TESTING $<TARGET_PROPERTY:blake3,COMPILE_DEFINITIONS>)
target_link_libraries(blake3_levels_test PRIVATE blake3_cpp)
add_test(NAME blake3_levels_test COMMAND blake3_levels_test)
