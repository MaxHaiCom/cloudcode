#!/bin/bash
# Prepare standalone tools without changing the approved browser image or its profile.
set -euo pipefail
umask 077
src=/opt/ocic-browser-013/os
dest=/opt/ocic-app-015
[[ $EUID == 0 && $(uname -n) == example-primary && $(uname -m) == aarch64 ]]
[[ $(realpath "$src") == "$src" && ! -e $dest && ! -L $dest ]]
[[ -z $(find "$src/home" -mindepth 2 -print -quit) && -z $(find "$src/tmp" -mindepth 1 -print -quit) ]]
! findmnt -rn -o TARGET | grep -q "^$src/" || exit 1
[[ $(sha256sum /opt/ocic-browser-013/webgate | cut -d' ' -f1) = REBUILD_PIN_022 ]]
work=$(mktemp -d /opt/.ocic-map-packages.XXXXXXXX)
trap '[[ "$work" == /opt/.ocic-map-packages.???????? ]] && rm -rf --one-file-system -- "$work"' EXIT
mkdir -p "$work"/{upper,merged,work}
umask 022
unshare -m --propagation private bash -euc '
    cd "$1"
    mount -t overlay overlay -o lowerdir="$2",upperdir=upper,workdir=work merged
    mkdir -p merged/tmp/packages/partial
    chroot merged apt-get -o Dir::Cache::archives=/tmp/packages -y --no-install-recommends --download-only install xclip xvfb >apt.log 2>&1 || { tail -5 apt.log;exit 1; }
    mkdir -m 755 extra
    for f in merged/tmp/packages/*.deb; do dpkg-deb -x "$f" extra; done
    mkdir -p merged/opt/map
    mount --bind extra merged/opt/map
    for cmd in Xvfb xclip;do
        chroot merged env LD_LIBRARY_PATH=/opt/map/usr/lib/aarch64-linux-gnu ldd "/opt/map/usr/bin/$cmd" >"$cmd.libs"
        if grep "not found" "$cmd.libs";then exit 1;fi
    done
    chroot merged env LD_LIBRARY_PATH=/opt/map/usr/lib/aarch64-linux-gnu /opt/map/usr/bin/xclip -version
' bash "$work" "$src"
find "$work/extra" -type f -perm /6000 -exec chmod a-s {} +
install -d -m 0711 "$dest"
mv -T "$work/extra" "$dest/extra"
du -sh "$dest/extra";cd "$dest/extra/usr/bin";sha256sum Xvfb xclip
