#!/bin/bash
# Build libfridahost.so from the pinned Frida core devkit and bundle the pinned friTap agent.
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$DIR/env.sh"
source "$DIR/versions.env"
for tool in curl tar xz pip3 python3 unzip sha256sum; do command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }; done
W=$ROOT/src/frida
A=$ROOT/app-project/app/src/main
J=$A/jniLibs/arm64-v8a
rm -rf "$W"; mkdir -p "$W/dev" "$W/ft" "$J" "$A/assets"
echo "frida $FRIDA_VERSION, friTap $FRITAP_VERSION"
curl -fsSL --retry 5 --retry-all-errors -o "$W/devkit.tar.xz" "https://github.com/frida/frida/releases/download/$FRIDA_VERSION/frida-core-devkit-$FRIDA_VERSION-android-arm64.tar.xz"
echo "$FRIDA_DEVKIT_SHA256  $W/devkit.tar.xz" | sha256sum -c -
tar -xJf "$W/devkit.tar.xz" -C "$W/dev"
$CXX -x c -O2 -Wall -fPIE -pie -fstack-protector-strong -I"$W/dev" "$ROOT/helper/fridahost.c" -o "$W/fridahost" \
  -L"$W/dev" -lfrida-core -llog -ldl -lm -lz -pthread -static-libstdc++ \
  -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none
$STRIP -o "$J/libfridahost.so" "$W/fridahost"
chmod 755 "$J/libfridahost.so"
pip3 download "fritap==$FRITAP_VERSION" --no-deps --only-binary=:all: -d "$W/ft" -q
echo "$FRITAP_WHEEL_SHA256  $(ls "$W"/ft/*.whl)" | sha256sum -c -
unzip -oq "$W"/ft/*.whl 'friTap/fritap_agent.js' -d "$W/ft/x"
agent=$W/ft/x/friTap/fritap_agent.js
# The host answers the agent's config_batch / anti handshake; fail the build if the agent no longer does it.
for s in 'recvHandshake("config_batch"' 'recvHandshake("anti"' 'contentType: "keylog"'; do
  grep -qF "$s" "$agent" || { echo "friTap agent changed: missing $s" >&2; exit 1; }
done
cp "$agent" "$A/assets/fritap_agent.js"
