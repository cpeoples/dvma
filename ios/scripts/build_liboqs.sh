#!/usr/bin/env bash
# Build ios/third_party/liboqs.xcframework from the vendored liboqs submodule.
#
# Same source and minimal algorithm set as the Android NDK build
# (android/app/src/main/cpp/CMakeLists.txt): ML-KEM-768 (FIPS 203) and
# ML-DSA-65 (FIPS 204) only. Produces a device slice (arm64) and a fat
# simulator slice (arm64 + x86_64), then assembles the xcframework that
# wire_pqc.rb links into the Runner target.
#
# Idempotent: pass --force to rebuild from scratch. Requires CMake and Xcode.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ios_dir="$(cd "$here/.." && pwd)"
repo_root="$(cd "$ios_dir/.." && pwd)"
src="$repo_root/android/app/src/main/cpp/third_party/liboqs"
out="$ios_dir/third_party/liboqs.xcframework"
work="$ios_dir/third_party/.liboqs-build"

min_ios="15.0"
algs="KEM_ml_kem_768;SIG_ml_dsa_65"

if [[ "${1:-}" != "--force" && -e "$out/Info.plist" ]]; then
  echo "liboqs.xcframework already present; pass --force to rebuild." >&2
  exit 0
fi

if [[ ! -f "$src/CMakeLists.txt" ]]; then
  echo "liboqs submodule not checked out at $src." >&2
  echo "Run: git submodule update --init --recursive" >&2
  exit 1
fi

command -v cmake >/dev/null || for p in /opt/homebrew/bin /usr/local/bin; do
  [[ -x "$p/cmake" ]] && PATH="$p:$PATH" && break
done
command -v cmake >/dev/null || { echo "cmake not found (brew install cmake)." >&2; exit 1; }

# Configure and build a single-arch static lib. liboqs checks the target
# processor at configure time, so each arch is built on its own (one pass per
# slice) with CMAKE_SYSTEM_PROCESSOR set explicitly, which an iOS cross build
# otherwise leaves empty.
build_arch() {
  local name="$1" sysroot="$2" arch="$3" proc="$4"
  local dir="$work/$name"
  rm -rf "$dir"
  cmake -S "$src" -B "$dir" -G "Unix Makefiles" \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD="$algs" \
    -DOQS_DIST_BUILD=OFF \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_BUILD_FIPS=OFF \
    -DCMAKE_SYSTEM_NAME=iOS \
    -DCMAKE_SYSTEM_PROCESSOR="$proc" \
    -DCMAKE_OSX_SYSROOT="$sysroot" \
    -DCMAKE_OSX_ARCHITECTURES="$arch" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$min_ios" \
    -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build "$dir" --target oqs -j"$(sysctl -n hw.ncpu)" >/dev/null
  echo "$dir"
}

echo "building liboqs device slice (arm64)..." >&2
dev="$(build_arch device iphoneos arm64 arm64)"

echo "building liboqs simulator slices (arm64, x86_64)..." >&2
sim_arm="$(build_arch sim-arm64 iphonesimulator arm64 arm64)"
sim_x86="$(build_arch sim-x86_64 iphonesimulator x86_64 x86_64)"

# Merge the two simulator arches into one fat static lib.
sim_lib="$work/liboqs-sim-fat.a"
lipo -create "$sim_arm/lib/liboqs.a" "$sim_x86/lib/liboqs.a" -output "$sim_lib"

# liboqs installs headers under include/oqs, so passing the include dir keeps
# the oqs/ prefix (consumers include <oqs/oqs.h>).
rm -rf "$out"
xcodebuild -create-xcframework \
  -library "$dev/lib/liboqs.a" -headers "$dev/include" \
  -library "$sim_lib" -headers "$sim_arm/include" \
  -output "$out" >/dev/null

rm -rf "$work"
echo "wrote $out" >&2
