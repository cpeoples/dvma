# DVMA native memory-safety demo - INTENTIONALLY VULNERABLE.
# FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
#
# Builds the real NDK library exercised by native_code_memory_bugs and the
# other native memory-safety modules (unsafe_media_decoding,
# proximity_transfer_unsafe_parsing, zero_click_call_media_parse_sink). The
# vulnerable code is compiled with stack-protector OFF and _FORTIFY_SOURCE=0
# so the overflows/over-reads are not masked by hardening - the whole point is
# that genuine memory bugs ship in the .so for ghidra/gdb/frida analysis.
cmake_minimum_required(VERSION 3.18.1)
project(dvma_native)

# --- Real post-quantum crypto (liboqs) -------------------------------------
# liboqs is vendored as a git submodule under third_party/liboqs and pinned to
# a stable release (see .gitmodules). It is the open-quantum-safe reference
# implementation of the NIST PQC standards and provides the REAL ML-KEM-768
# (FIPS 203) and ML-DSA-65 (FIPS 204) used by the `quantum` training modules'
# secure comparison path. We build ONLY those two algorithms (a lean,
# auditable .so), as a static lib with no tests/docs, and link it into the
# existing dvma_native .so via the first-party JNI shim dvma_pqc_bridge.c.
set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_768;SIG_ml_dsa_65" CACHE STRING "" FORCE)
set(OQS_DIST_BUILD OFF CACHE BOOL "" FORCE)
set(OQS_USE_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_BUILD_FIPS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/liboqs)

add_library(dvma_native SHARED
    dvma_native_memory.c
    dvma_native_media.c
    dvma_native_proximity.c
    dvma_native_callmedia.c
    dvma_pqc_bridge.c)

target_include_directories(dvma_native PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/third_party/liboqs/include)

target_compile_options(dvma_native PRIVATE
    -fno-stack-protector
    -U_FORTIFY_SOURCE
    -D_FORTIFY_SOURCE=0
    -Wno-deprecated-declarations)

find_library(log-lib log)
target_link_libraries(dvma_native ${log-lib} oqs)
