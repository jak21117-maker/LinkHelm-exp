# LinkHelm-exp — WinDivert + SOCKS5 transparent data plane (v0.6.5).
#
# WinDivert is loaded dynamically at runtime: WinDivert.dll and WinDivert64.sys
# must sit next to LinkHelmExp.exe (see windivert/ and the packaging script).
#
# Release layout is an ALLOWLIST, never `copy build/*.exe`:
#   cmake -S . -B build -G "MinGW Makefiles" -DLH_BUILD_TESTS=OFF
#         -DLH_BUILD_DIAGNOSTICS=OFF
#   cmake --build build --parallel
#   cmake --install build --prefix <staging>
# Tests and diagnostics are separate artifacts built by CI with the options ON.
cmake_minimum_required(VERSION 3.16)
project(LinkHelmExp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(LH_BUILD_TESTS "Build CI test binaries (not shipped in win64.zip)" OFF)
option(LH_BUILD_DIAGNOSTICS "Build LinkHelmProbe diagnostics binary" OFF)

if(NOT CMAKE_CXX_COMPILER)
    set(CMAKE_CXX_COMPILER "${CMAKE_CURRENT_SOURCE_DIR}/../toolchain/mingw64/bin/g++.exe")
endif()

# ---------------------------------------------------------------------------
# Production engine. v0.7.1: LH-Mux is fully removed; SOCKS5 is the only
# data plane. LinkCoord is a header-only pure classifier (link_coord.h);
# link_coord.cpp no longer exists.
# ---------------------------------------------------------------------------
add_executable(LinkHelmExp WIN32
    src/app_main.cpp
    src/net_control.cpp
    src/tray.cpp
    src/log_writer.cpp
    src/textconv.cpp
    src/textconv.cpp
    src/file_transfer.cpp
    src/exp_socks5.cpp
    src/exp_engine.cpp
)
target_include_directories(LinkHelmExp PRIVATE src windivert)
target_compile_definitions(LinkHelmExp PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(LinkHelmExp PRIVATE
    -fno-rtti -fno-exceptions -Os -ffunction-sections -fdata-sections)
target_link_libraries(LinkHelmExp PRIVATE
    winhttp iphlpapi shlwapi advapi32 comctl32 shell32 user32 gdi32 ws2_32
    wsock32 ole32 oleaut32 comdlg32)
set_target_properties(LinkHelmExp PROPERTIES
    LINK_FLAGS "-municode -mwindows -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections")

install(TARGETS LinkHelmExp RUNTIME DESTINATION .)
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/README_zh.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/RELEASE_NOTES.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/SECURITY.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/exp_policy.ini.example"
    "${CMAKE_CURRENT_SOURCE_DIR}/linkhelm_direct_exes.txt.example"
    "${CMAKE_CURRENT_SOURCE_DIR}/windivert/WinDivert.dll"
    "${CMAKE_CURRENT_SOURCE_DIR}/windivert/WinDivert64.sys"
    DESTINATION .)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/engine/" DESTINATION engine
        FILES_MATCHING PATTERN "linkhelm_ics.exe")

# ---------------------------------------------------------------------------
# Diagnostics: ONE LinkHelmProbe.exe with socks5 / health / driver
# subcommands. Results stay separate; SKIP never counts as a pass.
# ---------------------------------------------------------------------------
if(LH_BUILD_DIAGNOSTICS)
    add_executable(LinkHelmProbe
        tools/probe_main.cpp
        tools/probe_common.cpp
        tools/probe_socks5.cpp
        tools/probe_health.cpp
        tools/probe_driver.cpp
        src/exp_socks5.cpp
    )
    target_include_directories(LinkHelmProbe PRIVATE src windivert tools)
    target_compile_definitions(LinkHelmProbe PRIVATE
        UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(LinkHelmProbe PRIVATE -fno-rtti -fno-exceptions -Os)
    target_link_libraries(LinkHelmProbe PRIVATE ws2_32 wsock32 shell32)
    set_target_properties(LinkHelmProbe PROPERTIES
        LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")
endif()

# ---------------------------------------------------------------------------
# CI-only tests. They include production sources directly where required, so
# link them against the same support objects as the main executable.
# ---------------------------------------------------------------------------
if(LH_BUILD_TESTS)
    add_executable(exp_selftest
        tests/exp_selftest.cpp src/exp_socks5.cpp src/net_control.cpp src/textconv.cpp)
    add_executable(relay_policy_test
        tests/relay_policy_test.cpp src/exp_socks5.cpp src/net_control.cpp src/textconv.cpp)
    add_executable(coord_test tests/coord_test.cpp)
    add_executable(tcp_io_lane_test tests/tcp_io_lane_test.cpp)
    add_executable(event_groups_test tests/event_groups_test.cpp)
    target_compile_options(event_groups_test PRIVATE -UNDEBUG)
    add_executable(tcp_io_pool_test tests/tcp_io_pool_test.cpp)
    target_compile_options(tcp_io_pool_test PRIVATE -UNDEBUG)
    add_executable(deadline_recv_test tests/deadline_recv_test.cpp)
    add_executable(cancel_io_test tests/cancel_io_test.cpp)
    add_executable(file_transfer_test tests/file_transfer_test.cpp src/file_transfer.cpp src/textconv.cpp)
    target_compile_options(cancel_io_test PRIVATE -UNDEBUG)
    # Assertions in these test executables include the actual socket operations.
    target_compile_options(coord_test PRIVATE -UNDEBUG)
    target_compile_options(tcp_io_lane_test PRIVATE -UNDEBUG)
    target_compile_options(deadline_recv_test PRIVATE -UNDEBUG)
    foreach(t exp_selftest relay_policy_test coord_test tcp_io_lane_test tcp_io_pool_test deadline_recv_test cancel_io_test event_groups_test)
        target_include_directories(${t} PRIVATE src windivert)
        target_compile_definitions(${t} PRIVATE
            UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(${t} PRIVATE -fno-rtti -fno-exceptions)
        target_link_libraries(${t} PRIVATE ws2_32 wsock32 iphlpapi ole32 oleaut32)
        set_target_properties(${t} PROPERTIES
            LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")
    endforeach()
endif()
