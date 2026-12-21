#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p dist
cc -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
   -fPIE -pie -Wl,-z,relro,-z,now -o dist/kaliprevsecd prevention/host/kaliprevsecd.c
python3 -m PyInstaller --clean --onefile --noconfirm --name kaliprevsec \
    --specpath build --distpath dist prevention/kaliprevsec.py
cp prevention/host/kaliprevsec@.service dist/
cd dist
sha256sum kaliprevsec kaliprevsecd kaliprevsec@.service > SHA256SUMS
