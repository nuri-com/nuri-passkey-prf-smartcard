#!/bin/bash
# Root prerequisites for the Firefox FIDO2 UHID bridge (run once, as root).
# Loads the uhid kernel module, persists it across boots and grants the active
# local seat user access to /dev/uhid, the same mechanism udev uses for FIDO
# hidraw devices.
set -euo pipefail

modprobe uhid
echo "uhid" > /etc/modules-load.d/uhid.conf
echo "loaded uhid; /etc/modules-load.d/uhid.conf written"

cat > /etc/udev/rules.d/70-uhid-uaccess.rules <<'EOF'
# /dev/uhid is used by the user-session fido2-smartcard-bridge to create a
# virtual FIDO2 HID device. Grant the active seat user access (ACL via uaccess).
SUBSYSTEM=="misc", KERNEL=="uhid", TAG+="uaccess"
EOF
udevadm control --reload
udevadm trigger --name-match=uhid
echo "udev rule installed and /dev/uhid re-triggered"

echo "--- /dev/uhid ---"
ls -la /dev/uhid
getfacl -p /dev/uhid 2>/dev/null || true
echo "--- module ---"
grep -qw uhid /proc/modules && echo "uhid module: loaded" || echo "uhid module: NOT loaded"
