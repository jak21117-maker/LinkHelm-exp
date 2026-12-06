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
# Production engine. LH-Mux/1 is compiled into the product as a protocol
# foundation, but TransportMode defaults to legacy and no data plane is
# switched until the dual-platform QUIC POC passes (review stages C/D).
# ---------------------------------------------------------------------------
add_executable(LinkHelmExp WIN32
    src/app_main.cpp
    src/net_control.cpp
    src/tray.cpp
    src/file_transfer.cpp
    src/exp_socks5.cpp
    src/exp_engine.cpp
    src/lh_mux.cpp
    src/lh_mux_net.cpp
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
# Diagnostics: ONE LinkHelmProbe.exe with socks5 / fast-ab / health / driver
# subcommands. Results stay separate; SKIP never counts as a pass.
# ---------------------------------------------------------------------------
if(LH_BUILD_DIAGNOSTICS)
    add_executable(LinkHelmProbe
        tools/probe_main.cpp
        tools/probe_common.cpp
        tools/probe_socks5.cpp
        tools/probe_fast_ab.cpp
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
        tests/exp_selftest.cpp src/exp_socks5.cpp src/net_control.cpp src/lh_mux.cpp src/lh_mux_net.cpp)
    add_executable(relay_policy_test
        tests/relay_policy_test.cpp src/exp_socks5.cpp src/net_control.cpp src/lh_mux.cpp src/lh_mux_net.cpp)
    add_executable(mux_test tests/mux_test.cpp src/lh_mux.cpp src/lh_mux_net.cpp)
    add_executable(mux_e2e_test tests/mux_e2e_test.cpp src/lh_mux.cpp src/lh_mux_net.cpp)
    foreach(t exp_selftest relay_policy_test mux_test mux_e2e_test)
        target_include_directories(${t} PRIVATE src windivert)
        target_compile_definitions(${t} PRIVATE
            UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(${t} PRIVATE -fno-rtti -fno-exceptions)
        target_link_libraries(${t} PRIVATE ws2_32 wsock32 iphlpapi ole32 oleaut32)
        set_target_properties(${t} PROPERTIES
            LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")
    endforeach()
endif()
