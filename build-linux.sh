#!/usr/bin/env bash
# Build DARK.dylib (arm64, iOS 14.0+) tren Linux.
# Tu tim toolchain:  ~/tc/...  hoac  /opt/deepbot-toolchain/...
set -euo pipefail
cd "$(dirname "$0")"

SDK=""
CLANG=""
LD=""
SIGN=""

for base in "$HOME/tc" /opt/deepbot-toolchain; do
  [ -d "$base" ] || continue
  # toolchain clang
  for c in "$base"/clang+llvm-*/bin/clang "$base"/ios-*/swift/usr/bin/clang; do
    [ -x "$c" ] && [ -z "$CLANG" ] && CLANG="$c"
  done
  # linker
  for l in "$base"/clang+llvm-*/bin/ld64.lld "$base"/ios-sdk-*/darwin.artifactbundle/toolset/bin/ld64.lld; do
    [ -x "$l" ] && [ -z "$LD" ] && LD="$l"
  done
  # sdk
  for s in "$base"/sdks/iPhoneOS*.sdk "$base"/ios-sdk-*/darwin.artifactbundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk; do
    [ -d "$s" ] && [ -z "$SDK" ] && SDK="$s"
  done
  # signer
  for g in "$base"/sign/rcodesign "$base"/ios-*/sign/rcodesign; do
    [ -x "$g" ] && [ -z "$SIGN" ] && SIGN="$g"
  done
done

[ -n "$CLANG" ] || { echo "khong tim thay clang iOS"; exit 1; }
[ -n "$LD" ]    || { echo "khong tim thay ld64.lld"; exit 1; }
[ -n "$SDK" ]   || { echo "khong tim thay iPhoneOS.sdk"; exit 1; }

echo "clang : $CLANG"
echo "ld    : $LD"
echo "sdk   : $SDK"

TARGET="arm64-apple-ios14.0"
CFLAGS=(-target "$TARGET" -isysroot "$SDK" -nostdinc++ -isystem "$SDK/usr/include/c++/v1"
        -fobjc-arc -std=c++17 -O2 -w -fvisibility=hidden -I.)
mkdir -p build; rm -f build/*.o

SRCS=(ImGuiDrawView.mm substrate_stub.c AntiBan/AntiBan.mm
      Esp/ImGuiLoad.m Esp/JHUIViewControllerDecoupler.m Esp/DTTJailbreakDetection.m Esp/FTNotificationIndicator.m Esp/JHDragView.m Esp/JHPP.m Esp/LoadView.mm
      IMGUI/imgui.cpp IMGUI/imgui_draw.cpp IMGUI/imgui_tables.cpp IMGUI/imgui_widgets.cpp IMGUI/imgui_impl_metal.mm
      hook/hook.c hook/mach_excServer.c)

echo "[1/3] compile ${#SRCS[@]} files"
for f in "${SRCS[@]}"; do
  o="build/$(echo "$f" | tr '/' '_' | sed 's/\.[^.]*$//').o"
  echo "  $f"
  case "$f" in
    *.c) "$CLANG" -target "$TARGET" -isysroot "$SDK" -std=c11 -O2 -w -I. -c "$f" -o "$o" ;;
    *.m) "$CLANG" -target "$TARGET" -isysroot "$SDK" -fobjc-arc -O2 -w -I. -c "$f" -o "$o" ;;
    *)   "$CLANG" "${CFLAGS[@]}" -c "$f" -o "$o" ;;
  esac
done

echo "[2/3] link"
"$LD" -arch arm64 -platform_version ios 14.0 16.5 -dylib \
  -install_name @executable_path/DARK.dylib -syslibroot "$SDK" -L"$SDK/usr/lib" \
  -o DARK.dylib.unsigned build/*.o JRMemory.framework/JRMemory \
  -framework UIKit -framework Foundation -framework Security -framework QuartzCore \
  -framework CoreGraphics -framework CoreText -framework AVFoundation -framework Accelerate \
  -framework GLKit -framework SystemConfiguration -framework GameController -framework Metal -framework MetalKit \
  -lobjc -lSystem -lc++

echo "[3/3] sign"
if [ -n "$SIGN" ]; then
  "$SIGN" sign --binary-identifier DARK DARK.dylib.unsigned DARK.dylib
  rm -f DARK.dylib.unsigned
else
  echo "  (khong co rcodesign -> giu file chua ky, TrollStore se ky khi cai)"
  mv DARK.dylib.unsigned DARK.dylib
fi

file DARK.dylib; ls -la DARK.dylib
