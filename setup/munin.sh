#!/bin/bash
# Ensure Munin is removed (replaced by built-in Admin Dashboard metrics)
# Fast-skips immediately if Munin is already absent.
########################################################################

source setup/functions.sh
source /etc/mailinabox.conf

# Check if anything from Munin actually exists before doing any work
if ! dpkg -s munin >/dev/null 2>&1 \
	&& ! dpkg -s munin-node >/dev/null 2>&1 \
	&& [ ! -f /lib/systemd/system/munin.service ] \
	&& [ ! -d /etc/munin ] \
	&& [ ! -d /var/cache/munin ]; then
	return 0 2>/dev/null || exit 0
fi

echo "Cleaning up legacy Munin installation..."

for svc in munin munin-node; do
	if systemctl list-unit-files | grep -q "^${svc}\.service"; then
		systemctl stop "$svc" 2>/dev/null || true
		systemctl disable "$svc" 2>/dev/null || true
	fi
done

rm -f /lib/systemd/system/munin.service /etc/systemd/system/munin.service
rm -f /usr/local/lib/mailinabox/munin_start.sh
rm -f /etc/cron.d/munin /etc/cron.d/munin-node
systemctl daemon-reload 2>/dev/null || true

if dpkg -s munin >/dev/null 2>&1 || dpkg -s munin-node >/dev/null 2>&1; then
	DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge munin munin-node munin-common munin-plugins-core munin-plugins-extra >/dev/null 2>&1 || true
	DEBIAN_FRONTEND=noninteractive apt-get -qq -y autoremove >/dev/null 2>&1 || true
fi

rm -rf /var/cache/munin /var/lib/munin /var/log/munin /etc/munin 2>/dev/null || true
