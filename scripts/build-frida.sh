#!/bin/bash
# Build libfridahost.so from the pinned Frida core devkit, libfridapatch.so (LIEF-based
# stealth rename, see helper/fridapatch.cpp) and compile the pinned friTap agent from source.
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
# find_asset REPO NAME: prints "asset-url sha256-digest" on stdout, or nothing
# (never fails the build) if that repo has no release tagged $FRIDA_VERSION or
# no matching asset in it.
find_asset() {
  local body
  body=$(gh_get -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$1/releases/tags/$FRIDA_VERSION" 2>/dev/null) || true
  [ -n "$body" ] || return 0  # no release tagged $FRIDA_VERSION (curl failed, e.g. 404): nothing to use
  REPO="$1" NAME="$2" node -e 'let r; try { r = JSON.parse(require("fs").readFileSync(0, "utf8")); } catch { process.exit(0); }
const a = (r.assets || []).find(x => x.name === process.env.NAME);
if (!a) process.exit(0);
const sha = (a.digest || "").replace(/^sha256:/, "");
if (!sha) { console.error(process.env.REPO + ": asset has no sha256 digest, skipping"); process.exit(0); }
console.log(a.url + " " + sha);' <<<"$body"
}
# Prefer zer0def/undetected-frida's devkit (frida-core built from source with
# community anti-detection patches) when it happens to cover this pinned
# version; that repo lags upstream and isn't always buildable, so silently
# fall back to the official frida/frida devkit otherwise. Either way the
# devkit is verified against the sha256 GitHub itself computed for that
# asset (not a hand-pinned constant: the patched source changes per-version).
read -r UF_URL UF_SHA <<<"$(find_asset zer0def/undetected-frida undetected-frida-core-devkit-$FRIDA_VERSION-android-arm64.tar.xz)"
if [ -n "${UF_URL:-}" ]; then
  echo "Using zer0def/undetected-frida devkit for $FRIDA_VERSION"
  gh_get -H "Accept: application/octet-stream" -o "$W/devkit.tar.xz" "$UF_URL"
  echo "$UF_SHA  $W/devkit.tar.xz" | sha256sum -c -
else
  echo "undetected-frida has no build for $FRIDA_VERSION, using the official frida/frida devkit"
  NAME=frida-core-devkit-$FRIDA_VERSION-android-arm64.tar.xz
  URL=$(gh_get -H "Accept: application/vnd.github+json" "https://api.github.com/repos/frida/frida/releases/tags/$FRIDA_VERSION" \
    | NAME="$NAME" node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8"));
const a = r.assets.find(x => x.name === process.env.NAME);
if (!a) { console.error("Asset not found: " + process.env.NAME); process.exit(1); }
console.log(a.url);')
  gh_get -H "Accept: application/octet-stream" -o "$W/devkit.tar.xz" "$URL"
  echo "$FRIDA_DEVKIT_SHA256  $W/devkit.tar.xz" | sha256sum -c -
fi
tar -xJf "$W/devkit.tar.xz" -C "$W/dev"
$CXX -x c -O2 -Wall -fPIE -pie -fstack-protector-strong -I"$W/dev" "$ROOT/helper/fridahost.c" -o "$W/fridahost" \
  -L"$W/dev" -lfrida-core -llog -ldl -lm -lz -pthread -static-libstdc++ \
  -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none
$STRIP -o "$J/libfridahost.so" "$W/fridahost"
chmod 755 "$J/libfridahost.so"
# fridapatch: renames a few well-known Frida/GLib runtime strings (thread/main-loop
# names, GLib/GumJS class names) in libfridahost.so with LIEF (same-length only)
# right before each hook; built against LIEF's prebuilt Android AArch64 SDK,
# fetched through the GitHub API the same way as the Frida devkit above.
NAME=LIEF-$LIEF_VERSION-Android-aarch64.tar.gz
URL=$(gh_get -H "Accept: application/vnd.github+json" "https://api.github.com/repos/lief-project/LIEF/releases/tags/$LIEF_VERSION" \
  | NAME="$NAME" node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8"));
const a = r.assets.find(x => x.name === process.env.NAME);
if (!a) { console.error("Asset not found: " + process.env.NAME); process.exit(1); }
console.log(a.url);')
gh_get -H "Accept: application/octet-stream" -o "$W/lief.tar.gz" "$URL"
echo "$LIEF_ANDROID_AARCH64_SHA256  $W/lief.tar.gz" | sha256sum -c -
mkdir -p "$W/lief"
tar -xzf "$W/lief.tar.gz" -C "$W/lief" --strip-components=1
$CXX -std=c++17 -O2 -Wall -fPIE -pie -fstack-protector-strong -I"$W/lief/include" "$ROOT/helper/fridapatch.cpp" -o "$W/fridapatch" \
  -L"$W/lief/lib" -lLIEF -llog -ldl -lm -static-libstdc++ \
  -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none -Wl,-rpath,'$ORIGIN'
$STRIP -o "$J/libfridapatch.so" "$W/fridapatch"
chmod 755 "$J/libfridapatch.so"
cp "$W/lief/lib/libLIEF.so" "$J/libLIEF.so"
chmod 755 "$J/libLIEF.so"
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
