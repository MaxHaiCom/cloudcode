#!/bin/bash
# Provision the isolated Debian root only. Requires the Primary staging tools,
# Ubuntu Debian archive keys and an already verified 0.13 webgate.
set -euo pipefail
[[ $EUID = 0 && $(uname -n) = example-primary && $(uname -m) = aarch64 ]]
base=/opt/ocic-web-stage-015
[[ $(stat -c '%u' "$base") = 0 && ! -L "$base" && ! -L /opt/ocic-firefox-014 ]]
[[ $(sha256sum /opt/ocic-browser-013/webgate | cut -d' ' -f1) = REBUILD_PIN_022 ]]
set -eu
umask 022
root=/opt/ocic-firefox-014
test ! -e "$root"
for i in 834 835;do if getent passwd "$i" >/dev/null || getent group "$i" >/dev/null;then exit 1;fi;done
mkdir -m 0711 "$root"; cd "$root"
export DEBOOTSTRAP_DIR="$base/tools/usr/share/debootstrap"
unshare -m --propagation private "$base/tools/usr/sbin/debootstrap" --keyring="$base/tools/usr/share/keyrings/debian-archive-keyring.gpg" --variant=minbase --include=ca-certificates,apt --arch=arm64 trixie "$root/os" https://deb.debian.org/debian >"$base/firefox-boot.log" 2>&1 || { tail -8 "$base/firefox-boot.log";exit 1; }
printf '#!/bin/sh\nexit 101\n' >os/usr/sbin/policy-rc.d;chmod 755 os/usr/sbin/policy-rc.d
printf '%s\n' 'deb https://deb.debian.org/debian trixie main' 'deb https://deb.debian.org/debian-security trixie-security main' >os/etc/apt/sources.list
unshare -m --propagation private /bin/bash -ec '
mount -t proc proc os/proc
chroot os /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive /bin/sh -ec "apt-get update && apt-get install -y --no-install-recommends firefox-esr fonts-noto-cjk fonts-liberation tigervnc-standalone-server xauth socat python3 openbox xdotool x11-utils xkb-data xclip && apt-get clean"
' >"$base/firefox-apt.log" 2>&1 || { tail -12 "$base/firefox-apt.log"; exit 1; }
chroot os groupadd -g 834 browser; chroot os useradd -M -u 834 -g 834 -d /home/browser browser
install -d -m 700 -o 834 -g 834 os/home/browser profile
install -d -m 0755 os/run/ociwebgate os/usr/lib/firefox-esr/distribution
find os -type f -perm /6000 -exec chmod a-s {} +
install -m 0555 /opt/ocic-browser-013/webgate ./webgate
sha256sum webgate
chroot os dpkg-query -W firefox-esr; du -sh os
