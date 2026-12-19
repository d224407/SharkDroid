#!/bin/bash
# Fetch the latest Frida core devkit and friTap agent, then build libfridahost.so.
set -euo pipefail
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/env.sh"
for tool in curl tar pip3; do command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }; done
W=$ROOT/src/frida
A=$ROOT/app-project/app/src/main
J=$A/jniLibs/arm64-v8a
rm -rf "$W"; mkdir -p "$W/dev" "$W/ft" "$J" "$A/assets/licenses"
if [[ -n "${FRIDA_VERSION:-}" ]]; then ver=$FRIDA_VERSION
else ver=$(curl -fsSL https://api.github.com/repos/frida/frida/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1); fi
[[ -n "$ver" ]] || { echo "Cannot resolve Frida version" >&2; exit 1; }
echo "frida $ver"
curl -fsSL -o "$W/devkit.tar.xz" "https://github.com/frida/frida/releases/download/$ver/frida-core-devkit-$ver-android-arm64.tar.xz"
tar -xJf "$W/devkit.tar.xz" -C "$W/dev"
$CXX -O2 -Wall -fPIE -pie -fstack-protector-strong -I"$W/dev" "$ROOT/helper/fridahost.c" -o "$W/fridahost" \
  -L"$W/dev" -lfrida-core -llog -ldl -lm -lz -pthread -static-libstdc++ \
  -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none
$STRIP -o "$J/libfridahost.so" "$W/fridahost"
chmod 755 "$J/libfridahost.so"
pip3 download fritap --no-deps --no-binary=:none: --only-binary=:all: -d "$W/ft" -q
unzip -oq "$W"/ft/*.whl 'friTap/fritap_agent.js' 'friTap-*/licenses/*' -d "$W/ft/x" || unzip -oq "$W"/ft/*.whl 'friTap/fritap_agent.js' -d "$W/ft/x"
cp "$W/ft/x/friTap/fritap_agent.js" "$A/assets/fritap_agent.js"
curl -fsSL -o "$A/assets/licenses/frida.txt" "https://raw.githubusercontent.com/frida/frida/$ver/COPYING"
curl -fsSL -o "$A/assets/licenses/GPL-3.0.txt" "https://www.gnu.org/licenses/gpl-3.0.txt"
echo "$ver" > "$A/assets/frida-version.txt"
