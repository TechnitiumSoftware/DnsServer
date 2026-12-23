#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
library="$repo/../TechnitiumLibrary"
output="${1:-$repo/dist}"
mkdir -p "$output"
output=$(CDPATH= cd -- "$output" && pwd)
work=$(mktemp -d "$output/.technitium-appimage.XXXXXX")
appdir="$work/AppDir"
libdir=/lib/x86_64-linux-gnu

if [ "$(uname -m)" != x86_64 ] || [ ! -d "$library" ]; then
    echo "Requires x86-64 Ubuntu 24.04 and a sibling TechnitiumLibrary checkout." >&2
    exit 1
fi

dotnet build "$library/TechnitiumLibrary.ByteTree/TechnitiumLibrary.ByteTree.csproj" -c Release
dotnet build "$library/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj" -c Release
dotnet build "$library/TechnitiumLibrary.Security.OTP/TechnitiumLibrary.Security.OTP.csproj" -c Release
dotnet publish "$repo/DnsServerApp/DnsServerApp.csproj" -c Release -r linux-x64 \
    --self-contained true -p:PublishSingleFile=false -p:RuntimeFrameworkVersion=10.0.16 -o "$work/publish"

curl -fL https://github.com/pkgforge-dev/Anylinux-sharun/releases/download/3.12.1/sharun%2Bhelper-libs-x86_64.tar -o "$work/sharun.tar"
echo "40c133583e34996f9cfeabccea1760550d2c2520b5465f4e366a3659433f8c97  $work/sharun.tar" | sha256sum -c
curl -fL https://github.com/pkgforge-dev/appimagetool/releases/download/0.7.1/appimagetool-full-x86_64-linux -o "$work/appimagetool"
echo "072f5650fd6bc480f33598cddb1ac96a4676f41bb3f38cdef88d381ab1916d10  $work/appimagetool" | sha256sum -c
chmod +x "$work/appimagetool"
mkdir -p "$work/tools" "$appdir/bin" "$appdir/.bin" "$appdir/lib" "$appdir/share" "$appdir/licenses"
tar -xf "$work/sharun.tar" -C "$work/tools"
cp -a "$work/publish/." "$appdir/.bin/"
cp "$work/tools/sharun" "$appdir/sharun"
cp "$work/tools/sharun" "$appdir/AppRun"
cp "$work/tools/dash" "$appdir/dash"
cp "$work/tools/dash-COPYING" "$appdir/dash-COPYING"
ln "$appdir/sharun" "$appdir/bin/DnsServerApp"
for path in "$appdir"/.bin/*; do
    name=${path##*/}
    if [ "$name" != DnsServerApp ]; then
        ln -s "../.bin/$name" "$appdir/bin/$name"
    fi
done
cp "$repo/appimage/AppRun.sh" "$appdir/AppRun.sh"
chmod +x "$appdir/AppRun.sh"
cp "$repo/appimage/technitium-dns.desktop" "$appdir/technitium-dns.desktop"
cp "$repo/DnsServerCore/www/img/logo.png" "$appdir/technitium-dns.png"
ln -s technitium-dns.png "$appdir/.DirIcon"
cp "$repo/LICENSE" "$appdir/LICENSE"

for name in ld-linux-x86-64.so.2 libc.so.6 libdl.so.2 libpthread.so.0 librt.so.1 \
    libm.so.6 libgcc_s.so.1 libstdc++.so.6 libz.so.1 libssl.so.3 libcrypto.so.3 \
    libresolv.so.2 libldap.so.2 liblber.so.2 libsasl2.so.2 libgnutls.so.30 \
    libp11-kit.so.0 libidn2.so.0 libunistring.so.5 libtasn1.so.6 libnettle.so.8 \
    libhogweed.so.6 libgmp.so.10 libffi.so.8 libgssapi_krb5.so.2 libkrb5.so.3 \
    libk5crypto.so.3 libcom_err.so.2 libkrb5support.so.0 libkeyutils.so.1; do
    cp -L "$libdir/$name" "$appdir/lib/"
done
cp -L "$libdir"/libicuuc.so* "$libdir"/libicui18n.so* "$libdir"/libicudata.so* \
    "$libdir"/libnss_*.so.2 "$appdir/lib/"
cp -a /usr/share/zoneinfo "$appdir/share/"

for package in libc6 libicu74 libssl3t64 libstdc++6 zlib1g libgcc-s1 tzdata libldap2 \
    libsasl2-2 libgnutls30t64 libp11-kit0 libidn2-0 libunistring5 libtasn1-6 \
    libnettle8t64 libhogweed6t64 libgmp10 libffi8 libgssapi-krb5-2 libkrb5-3 \
    libk5crypto3 libcom-err2 libkrb5support0 libkeyutils1; do
    cp "/usr/share/doc/$package/copyright" "$appdir/licenses/$package.txt"
done
packages="${NUGET_PACKAGES:-$HOME/.nuget/packages}"
for runtime in microsoft.netcore.app.runtime.linux-x64 microsoft.aspnetcore.app.runtime.linux-x64; do
    mkdir -p "$appdir/licenses/$runtime"
    find "$packages/$runtime/10.0.16" -maxdepth 1 -type f \
        \( -iname '*license*' -o -iname '*notice*' \) -exec cp -t "$appdir/licenses/$runtime" {} +
done
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(k.lower() for k,v in d["libraries"].items() if v["type"]=="package"))' "$work/publish/DnsServerApp.deps.json" > "$work/packages.txt"
while IFS= read -r package; do
    target="$appdir/licenses/$package"
    mkdir -p "$target"
    find "$packages/$package" -maxdepth 2 -type f \
        \( -iname '*license*' -o -iname '*notice*' -o -iname 'copying*' \) -exec cp -t "$target" {} +
done < "$work/packages.txt"
curl -fL https://raw.githubusercontent.com/pkgforge-dev/Anylinux-sharun/3.12.1/LICENSE -o "$appdir/licenses/sharun.txt"
"$work/appimagetool" --license > "$appdir/licenses/appimagetool.txt"
"$appdir/sharun" --gen-lib-path
unset GITHUB_REPOSITORY
SQUASHFS_METADATA_SIDECAR=1 "$work/appimagetool" "$appdir" --output "$output" \
    --name Technitium-DNS-Server-x86_64.AppImage
echo "Build workspace: $work"
