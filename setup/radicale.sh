#!/bin/bash
# Radicale CalDAV and CardDAV Server
# ----------------------------------
# Replaces Nextcloud with lightweight Python Radicale service (v3.4+ native IMAP auth).

source setup/functions.sh
source /etc/mailinabox.conf

echo "Configuring Radicale (CalDAV/CardDAV)..."

# One-time cleanup if legacy Nextcloud files still exist; skips immediately once clean
if [ -f /etc/cron.d/mailinabox-nextcloud ] || [ -f /etc/logrotate.d/nextcloud ] || [ -d /usr/local/lib/owncloud ] || [ -d "$STORAGE_ROOT/owncloud" ] || [ -d "$STORAGE_ROOT/owncloud-backup" ]; then
	rm -f /etc/cron.d/mailinabox-nextcloud /etc/logrotate.d/nextcloud
	rm -rf /usr/local/lib/owncloud "$STORAGE_ROOT/owncloud" "$STORAGE_ROOT/owncloud-backup"
fi

# Keep fail2ban happy if any legacy config references nextcloud.log
if grep -rq "nextcloud.log" /etc/fail2ban/ 2>/dev/null; then
	mkdir -p /var/log/mailinabox
	touch /var/log/mailinabox/nextcloud-disabled.log
fi

# Install Python venv & dependencies for Radicale
apt_install python3-venv python3-pip

RADICALE_DIR=/usr/local/lib/radicale
mkdir -p "$RADICALE_DIR"

if [ ! -d "$RADICALE_DIR/env" ]; then
	python3 -m venv "$RADICALE_DIR/env"
fi

# Install / update Radicale 3.4+ (includes native built-in IMAP auth; no external radicale-imap needed)
hide_output "$RADICALE_DIR/env/bin/pip" install --upgrade pip
hide_output "$RADICALE_DIR/env/bin/pip" install --upgrade "radicale>=3.4.1" passlib bcrypt

# Ensure radicale system user exists
if ! id -u radicale >/dev/null 2>&1; then
	useradd -r -s /bin/false -d /var/lib/radicale radicale
fi

# Create storage directory for CalDAV/CardDAV collections
mkdir -p "$STORAGE_ROOT/radicale/collections/collection-root"

# Pre-create default Contacts and Calendar collections for existing active mail users
# so Thunderbird, iOS, and Roundcube discover them immediately on first connect.
if [ -f "$STORAGE_ROOT/mail/users.sqlite" ] && command -v sqlite3 >/dev/null 2>&1; then
	for email in $(sqlite3 "$STORAGE_ROOT/mail/users.sqlite" "SELECT email FROM users WHERE email != '';" 2>/dev/null); do
		u_root="$STORAGE_ROOT/radicale/collections/collection-root/$email"
		if [ ! -d "$u_root/contacts" ]; then
			mkdir -p "$u_root/contacts"
			printf '{"D:displayname": "Contacts", "tag": "VADDRESSBOOK"}\n' > "$u_root/contacts/.Radicale.props"
		fi
		if [ ! -d "$u_root/calendar" ]; then
			mkdir -p "$u_root/calendar"
			printf '{"C:supported-calendar-component-set": "VEVENT,VJOURNAL,VTODO", "D:displayname": "Calendar", "tag": "VCALENDAR"}\n' > "$u_root/calendar/.Radicale.props"
		fi
	done
fi

chown -R radicale:radicale "$STORAGE_ROOT/radicale"
chmod 750 "$STORAGE_ROOT/radicale"
chmod 750 "$STORAGE_ROOT/radicale/collections"

# Configure Radicale with native IMAP auth against local Dovecot loopback (127.0.0.1:143)
mkdir -p /etc/radicale

cat > /etc/radicale/config <<EOF
[server]
hosts = 127.0.0.1:5232
max_connections = 50
max_content_length = 50000000
timeout = 30

[encoding]
request = utf-8
stock = utf-8

[storage]
filesystem_folder = $STORAGE_ROOT/radicale/collections

[auth]
type = imap
imap_host = 127.0.0.1:143
imap_security = none

[rights]
type = owner_only

[web]
type = internal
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
ReadWritePaths=$STORAGE_ROOT/radicale

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable radicale
restart_service radicale
