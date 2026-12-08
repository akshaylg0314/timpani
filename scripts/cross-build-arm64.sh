#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--inside" ]]; then
    common=(
        -DCMAKE_INSTALL_PREFIX=/usr
        -DCMAKE_INSTALL_LIBDIR=lib/aarch64-linux-gnu
        -DCMAKE_BUILD_TYPE=Release
    )
    cmake -S /src/timpani-n -B /output/timpani-n \
        "${common[@]}" \
        -DCMAKE_TOOLCHAIN_FILE=/src/timpani-n/toolchain-aarch64-gcc.cmake \
        -DCONFIG_TRACE_BPF=ON -DCONFIG_TRACE_BPF_EVENT=ON -DBUILD_TESTING=OFF
    cmake --build /output/timpani-n --parallel 4 --target timpani-n
    cmake -S /src/timpani-o -B /output/timpani-o \
        "${common[@]}" \
        -DCMAKE_TOOLCHAIN_FILE=/src/timpani-o/cmake/toolchain-aarch64-gcc.cmake \
        -DBUILD_TESTS=OFF
    cmake --build /output/timpani-o --parallel 4 --target timpani-o

    stage=$(mktemp -d /output/package-root.XXXXXX)
    chmod 0755 "$stage"
    DESTDIR="$stage" cmake --install /output/timpani-n
    DESTDIR="$stage" cmake --install /output/timpani-n/libtrpc
    dpkg-deb -e /input/timpani-n.deb "$stage/DEBIAN"
    dpkg-deb --fsys-tarfile /input/timpani-n.deb \
        | tar -x -C "$stage" ./etc/default/timpani-n \
            ./usr/lib/systemd/system/timpani-n.service
    sed -i 's/^Architecture: .*/Architecture: arm64/' "$stage/DEBIAN/control"
    size=$(du -sk "$stage" | awk '{print $1}')
    sed -i "s/^Installed-Size: .*/Installed-Size: $size/" "$stage/DEBIAN/control"
    (
        cd "$stage"
        find usr etc -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums
    )
    dpkg-deb --root-owner-group --build "$stage" /output/timpani-n-2.0.0-Linux-arm64.deb
    aarch64-linux-gnu-readelf -h "$stage/usr/bin/timpani-n"

    mkdir -p /output/runtime/timpani-o /output/runtime/usr/lib/aarch64-linux-gnu \
        /output/runtime/usr/share
    install -m 0755 /output/timpani-o/timpani-o /output/runtime/timpani-o/timpani-o
    cp -a /usr/lib/aarch64-linux-gnu/*.so* \
        /output/runtime/usr/lib/aarch64-linux-gnu/
    cp -a /output/timpani-o/libtrpc/libtrpc.so* \
        /output/runtime/usr/lib/aarch64-linux-gnu/
    cp -a /usr/share/doc /output/runtime/usr/share/
    cp /src/LICENSE /output/runtime/timpani-o/LICENSE
    aarch64-linux-gnu-readelf -h /output/runtime/timpani-o/timpani-o
    exit 0
fi

if [[ "$(uname -m)" != x86_64 ]]; then
    echo "ERROR: Run this cross-build on the designated x86_64 build host." >&2
    exit 1
fi
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$(cd "$script_dir/.." && pwd)"
package="${1:-}"
if [[ -z "$package" || ! -f "$package" ]]; then
    echo "Usage: bash scripts/cross-build-arm64.sh /path/to/reference/timpani-n-2.0.0-Linux.deb" >&2
    exit 1
fi
package="$(realpath "$package")"
if [[ "$(dpkg-deb -f "$package" Package)" != timpani-n \
    || "$(dpkg-deb -f "$package" Version)" != 2.0.0 ]]; then
    echo "ERROR: Reference package must be timpani-n version 2.0.0." >&2
    exit 1
fi
output="$source_dir/build/arm64"
mkdir -p "$output"
builder=localhost/timpani-arm64-build:bookworm
image=localhost/timpani-o:rpi-arm64
docker build --platform linux/amd64 -t "$builder" \
    -f "$script_dir/Dockerfile.arm64-cross-build" "$script_dir"
docker run --rm --user "$(id -u):$(id -g)" --security-opt label=disable \
    --cpus=4 --memory=8g \
    -v "$source_dir:/src:ro" -v "$output:/output:rw" \
    -v "$package:/input/timpani-n.deb:ro" \
    "$builder" /src/scripts/cross-build-arm64.sh --inside
docker build --platform linux/arm64 -t "$image" \
    -f "$script_dir/Dockerfile.arm64-runtime" "$output/runtime"
if [[ "$(docker image inspect --format '{{.Architecture}}' "$image")" != arm64 ]]; then
    echo "ERROR: Built TIMPANI-O image is not arm64." >&2
    exit 1
fi
docker save -o "$output/timpani-o-linux-arm64.tar" "$image"
printf 'ARM64 outputs: %s\n' "$output"
