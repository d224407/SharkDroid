#!/bin/bash
# Build libfridahost.so from the pinned Frida core devkit and compile the pinned friTap agent from source.
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$DIR/env.sh"
source "$DIR/versions.env"
for tool in curl tar xz git node npm sha256sum; do command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }; done
W=$ROOT/src/frida
A=$ROOT/app-project/app/src/main
J=$A/jniLibs/arm64-v8a
rm -rf "$W"; mkdir -p "$W/dev" "$J" "$A/assets"
echo "frida $FRIDA_VERSION, friTap $FRITAP_VERSION"
# Resolve the devkit asset through the GitHub API (a token only raises the rate limit).
TOKEN=${GH_TOKEN:-${GITHUB_TOKEN:-}}
AUTH=()
[ -z "$TOKEN" ] || AUTH=(-H "Authorization: Bearer $TOKEN")
gh_get() { curl -fsSL --retry 5 --retry-all-errors ${AUTH[@]+"${AUTH[@]}"} -H "X-GitHub-Api-Version: 2022-11-28" "$@"; }
NAME=frida-core-devkit-$FRIDA_VERSION-android-arm64.tar.xz
URL=$(gh_get -H "Accept: application/vnd.github+json" "https://api.github.com/repos/frida/frida/releases/tags/$FRIDA_VERSION" \
  | NAME="$NAME" node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8"));
const a = r.assets.find(x => x.name === process.env.NAME);
if (!a) { console.error("Asset not found: " + process.env.NAME); process.exit(1); }
console.log(a.url);')
gh_get -H "Accept: application/octet-stream" -o "$W/devkit.tar.xz" "$URL"
echo "$FRIDA_DEVKIT_SHA256  $W/devkit.tar.xz" | sha256sum -c -
tar -xJf "$W/devkit.tar.xz" -C "$W/dev"
$CXX -x c -O2 -Wall -fPIE -pie -fstack-protector-strong -I"$W/dev" "$ROOT/helper/fridahost.c" -o "$W/fridahost" \
  -L"$W/dev" -lfrida-core -llog -ldl -lm -lz -pthread -static-libstdc++ \
  -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none
$STRIP -o "$J/libfridahost.so" "$W/fridahost"
chmod 755 "$J/libfridahost.so"
git clone -q --depth 1 --branch "v$FRITAP_VERSION" https://github.com/fkie-cad/friTap.git "$W/fritap" 2>/dev/null
[ "$(git -C "$W/fritap" rev-parse HEAD)" = "$FRITAP_COMMIT" ] || { echo "friTap v$FRITAP_VERSION is not commit $FRITAP_COMMIT" >&2; exit 1; }
# Lockfile install without scripts, then fetch only the prebuilt native binding that frida-compile loads.
(cd "$W/fritap" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error \
  && npm rebuild frida --no-audit --no-fund --loglevel=error \
  && node_modules/.bin/frida-compile agent/fritap_agent.ts -S -o "$W/fritap_agent.js")
echo "$FRITAP_AGENT_SHA256  $W/fritap_agent.js" | sha256sum -c -
agent=$W/fritap_agent.js
# The host answers the agent's config_batch / anti handshake; fail the build if the agent no longer does it.
for s in 'recvHandshake("config_batch"' 'recvHandshake("anti"' 'contentType: "keylog"'; do
  grep -qF "$s" "$agent" || { echo "friTap agent changed: missing $s" >&2; exit 1; }
done
cp "$agent" "$A/assets/fritap_agent.js"
