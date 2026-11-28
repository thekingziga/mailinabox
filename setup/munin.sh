#!/bin/bash
# Remove Munin (replaced by built-in Admin Dashboard system metrics)
####################################################################

source setup/functions.sh
source /etc/mailinabox.conf

echo "Removing Munin (replaced by built-in Admin Dashboard metrics)..."

# Stop and disable Munin services if present from an earlier MiaB install
for svc in munin munin-node; do
	if systemctl list-unit-files | grep -q "^${svc}\.service"; then
		systemctl stop "$svc" 2>/dev/null || true
		systemctl disable "$svc" 2>/dev/null || true
	fi
done

# Remove MiaB Munin systemd unit, cron jobs, and startup script
rm -f /lib/systemd/system/munin.service
rm -f /etc/systemd/system/munin.service
rm -f /usr/local/lib/mailinabox/munin_start.sh
rm -f /etc/cron.d/munin /etc/cron.d/munin-node
systemctl daemon-reload 2>/dev/null || true

# Purge munin packages if installed (ignore errors if already absent)
if dpkg -s munin >/dev/null 2>&1 || dpkg -s munin-node >/dev/null 2>&1; then
	DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge munin munin-node munin-common munin-plugins-core munin-plugins-extra >/dev/null 2>&1 || true
	DEBIAN_FRONTEND=noninteractive apt-get -qq -y autoremove >/dev/null 2>&1 || true
fi

rm -rf /var/cache/munin /var/lib/munin /var/log/munin /etc/munin 2>/dev/null || true
