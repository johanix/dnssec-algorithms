#!/bin/sh
# Build a static, no-OpenSSL liboqs with the algorithms this repo wraps,
# and install a matching liboqs-go.pc pointing at it. Intended for NetBSD
# and Linux build hosts that produce standalone tdns binaries, and for
# iOS apps. For macOS binaries, prefer the dynamic pre-built /opt/local
# liboqs and liboqs-env.sh.
#
# Usage:
#   sh build-liboqs-static.sh [prefix [platform]]
#
# Default prefix: /usr/local/liboqs-static
# Default platform: this host. The others are iphoneos and iphonesimulator
# (arm64; needs a Mac with Xcode). IOS_MIN is the oldest iOS to run on,
# 17.0 if not set.
# Resulting .pc:  <prefix>/lib/pkgconfig/liboqs-go.pc
#
# After the script finishes, set:
#   export PKG_CONFIG_PATH=<prefix>/lib/pkgconfig:$PKG_CONFIG_PATH
# in the build environment, then `go build` your tdns binaries as
# usual.

set -e

PREFIX=${1:-/usr/local/liboqs-static}
PLATFORM=${2:-host}
VERSION=0.15.0
# In liboqs's own spelling. It ignores a name it does not know, so the
# result is checked below.
ALGS="falcon_512 falcon_1024 mayo_1 mayo_2 mayo_3 mayo_5 snova_SNOVA_24_5_4
   snova_SNOVA_25_8_3 snova_SNOVA_37_17_2 cross_rsdpg_128_small"

case "${PLATFORM}" in
   host) set -- ;;
   iphoneos|iphonesimulator)
      set -- -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_SYSTEM_PROCESSOR=arm64 \
         -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_SYSROOT="${PLATFORM}" \
         -DCMAKE_OSX_DEPLOYMENT_TARGET="${IOS_MIN:-17.0}" ;;
   *) echo "$0: unknown platform ${PLATFORM}" >&2; exit 1 ;;
esac

MINIMAL=""
for alg in ${ALGS}; do
   MINIMAL="${MINIMAL:+${MINIMAL};}SIG_${alg}"
done
BUILDDIR=$(mktemp -d -t liboqs-static-build.XXXXXX)

echo "==> Building liboqs ${VERSION} (static, no-OpenSSL, minimal-build)"
echo "    prefix:    ${PREFIX}"
echo "    platform:  ${PLATFORM}"
echo "    workspace: ${BUILDDIR}"

cd "${BUILDDIR}"
git clone --depth 1 --branch "${VERSION}" \
   https://github.com/open-quantum-safe/liboqs.git src
cd src
mkdir build && cd build

cmake \
   -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
   -DCMAKE_BUILD_TYPE=Release \
   -DBUILD_SHARED_LIBS=OFF \
   -DOQS_USE_OPENSSL=OFF \
   -DOQS_BUILD_ONLY_LIB=ON \
   -DOQS_MINIMAL_BUILD="${MINIMAL}" \
   "$@" ..

make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu || echo 1)"
make install

for alg in ${ALGS}; do
   grep -q "^#define OQS_ENABLE_SIG_${alg} 1" "${PREFIX}/include/oqs/oqsconfig.h" || {
      echo "$0: liboqs ${VERSION} was built without ${alg}" >&2; exit 1; }
done

# Drop a liboqs-go.pc that emits explicit static-link flags. The
# linker pulls in the .a directly via full path so we don't depend on
# -Wl,-Bstatic semantics that differ across GNU ld / lld.
mkdir -p "${PREFIX}/lib/pkgconfig"
cat > "${PREFIX}/lib/pkgconfig/liboqs-go.pc" <<EOF
LIBOQS_INCLUDE_DIR=${PREFIX}/include
LIBOQS_LIB_DIR=${PREFIX}/lib

Name: liboqs-go
Description: Go bindings for liboqs (static, no-OpenSSL build for production)
Version: ${VERSION}
Cflags: -I\${LIBOQS_INCLUDE_DIR}
Libs: \${LIBOQS_LIB_DIR}/liboqs.a
EOF

echo
echo "==> Done."
echo "    Static archive: ${PREFIX}/lib/liboqs.a"
echo "    pkg-config .pc: ${PREFIX}/lib/pkgconfig/liboqs-go.pc"
echo
echo "Add this to your shell / build environment:"
echo "    export PKG_CONFIG_PATH=${PREFIX}/lib/pkgconfig:\$PKG_CONFIG_PATH"
echo
echo "Go's build cache does not notice that a .pc file points at another"
echo "liboqs. Put the path where it does look:"
echo "    export CGO_CFLAGS=\"-O2 -g -I${PREFIX}/include\""
echo
echo "Then go-build your tdns binaries; liboqs will be statically"
echo "linked in, no runtime liboqs or libcrypto dependency."

rm -rf "${BUILDDIR}"
