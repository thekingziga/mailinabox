#!/bin/bash
# Radicale CalDAV and CardDAV Server
# ----------------------------------
# Replaces Nextcloud with lightweight Python Radicale service.

source setup/functions.sh
source /etc/mailinabox.conf

echo "Configuring Radicale (CalDAV/CardDAV)..."

# Disable and clean up Nextcloud if previously installed
if [ -f /etc/cron.d/mailinabox-nextcloud ]; then
	rm -f /etc/cron.d/mailinabox-nextcloud
fi
if [ -f /etc/logrotate.d/nextcloud ]; then
	rm -f /etc/logrotate.d/nextcloud
fi
# Disable fail2ban owncloud log monitoring if log doesn't exist
mkdir -p "$STORAGE_ROOT/owncloud"
touch "$STORAGE_ROOT/owncloud/nextcloud.log"

# Install Python venv & dependencies for Radicale
apt_install python3-venv python3-pip

RADICALE_DIR=/usr/local/lib/radicale
mkdir -p "$RADICALE_DIR"

if [ ! -d "$RADICALE_DIR/env" ]; then
	python3 -m venv "$RADICALE_DIR/env"
fi

# Install / update Radicale and radicale-imap
hide_output "$RADICALE_DIR/env/bin/pip" install --upgrade pip
hide_output "$RADICALE_DIR/env/bin/pip" install --upgrade radicale radicale-imap passlib bcrypt

# Ensure radicale user exists
if ! id -u radicale >/dev/null 2>&1; then
	useradd -r -s /bin/false -d /var/lib/radicale radicale
fi

# Create storage directory for CalDAV/CardDAV collections
mkdir -p "$STORAGE_ROOT/radicale/collections"
chown -R radicale:radicale "$STORAGE_ROOT/radicale"
chmod 750 "$STORAGE_ROOT/radicale"
chmod 750 "$STORAGE_ROOT/radicale/collections"

# Configure Radicale
mkdir -p /etc/radicale

cat > /etc/radicale/config <<EOF
[server]
hosts = 127.0.0.1:5232
max_connections = 50
max_content_length = 50000000
timeout = 30

[storage]
filesystem_folder = $STORAGE_ROOT/radicale/collections

[auth]
type = radicale_imap
imap_host = 127.0.0.1
imap_port = 143
imap_secure = False

[rights]
type = owner_only
EOF

# Create Systemd service
cat > /etc/systemd/system/radicale.service <<EOF
[Unit]
Description=Radicale CalDAV and CardDAV Server
After=network.target dovecot.service
Wants=dovecot.service

[Service]
User=radicale
Group=radicale
ExecStart=$RADICALE_DIR/env/bin/radicale --config /etc/radicale/config
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable radicale
restart_service radicale
