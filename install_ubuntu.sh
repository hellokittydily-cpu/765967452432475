#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run as root: sudo bash install_ubuntu.sh"; exit 1; fi
APP_DIR="/opt/smtp-reputation-manager"
SERVICE_USER="srm"
read -rp "Sending domain (e.g. example.com): " DOMAIN
read -rp "Dedicated IPv4 address: " IP
read -rp "Dashboard username [admin]: " DASH_USER
DASH_USER="${DASH_USER:-admin}"
read -rsp "Dashboard password (long unique password): " DASH_PASS; echo
read -rsp "SRM API key (different long random secret): " API_KEY; echo
read -rp "From address [orders@${DOMAIN}]: " FROM_EMAIL
FROM_EMAIL="${FROM_EMAIL:-orders@${DOMAIN}}"
read -rp "Server hostname [mail.${DOMAIN}]: " MAIL_HOST
MAIL_HOST="${MAIL_HOST:-mail.${DOMAIN}}"

if [[ ! "$DOMAIN" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then echo "Invalid domain"; exit 1; fi
if [[ ! "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then echo "This installer expects an IPv4 address"; exit 1; fi
if [[ "$DASH_PASS" == "CHANGE_ME" || ${#DASH_PASS} -lt 16 || ${#API_KEY} -lt 32 ]]; then echo "Use a dashboard password >=16 chars and API key >=32 chars"; exit 1; fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y postfix opendkim opendkim-tools python3 python3-venv python3-pip rsyslog ufw
# Ensure mail logs are available for the local Postfix event reader.
systemctl enable --now rsyslog

groupadd --system "$SERVICE_USER" 2>/dev/null || true
id "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --gid "$SERVICE_USER" --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
mkdir -p "$APP_DIR" "$APP_DIR/data"
cp -a . "$APP_DIR/"
chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

# OpenDKIM key and configuration.
KEY_DIR="/etc/opendkim/keys/${DOMAIN}"
mkdir -p "$KEY_DIR" /var/spool/postfix/opendkim
opendkim-genkey -b 2048 -d "$DOMAIN" -s srm -D "$KEY_DIR"
chown -R opendkim:opendkim "$KEY_DIR"
chmod 600 "$KEY_DIR/srm.private"
chown opendkim:postfix /var/spool/postfix/opendkim
chmod 750 /var/spool/postfix/opendkim

cat >/etc/opendkim.conf <<EOF
Syslog                  yes
UMask                   002
Mode                    sv
Canonicalization        relaxed/simple
Socket                  local:/var/spool/postfix/opendkim/opendkim.sock
UserID                  opendkim:postfix
KeyTable                /etc/opendkim/KeyTable
SigningTable            refile:/etc/opendkim/SigningTable
TrustedHosts            /etc/opendkim/TrustedHosts
OversignHeaders         From
EOF
echo "srm._domainkey.${DOMAIN} ${DOMAIN}:srm:/etc/opendkim/keys/${DOMAIN}/srm.private" >/etc/opendkim/KeyTable
echo "*@${DOMAIN} srm._domainkey.${DOMAIN}" >/etc/opendkim/SigningTable
cat >/etc/opendkim/TrustedHosts <<EOF
127.0.0.1
::1
localhost
${MAIL_HOST}
EOF
if grep -q '^SOCKET=' /etc/default/opendkim; then
  sed -i 's|^SOCKET=.*|SOCKET="local:/var/spool/postfix/opendkim/opendkim.sock"|' /etc/default/opendkim
else
  echo 'SOCKET="local:/var/spool/postfix/opendkim/opendkim.sock"' >>/etc/default/opendkim
fi
usermod -aG postfix opendkim || true

# Outbound-only Postfix: SMTP daemon is bound to loopback, not exposed as an open relay.
postconf -e "myhostname = ${MAIL_HOST}"
postconf -e "mydomain = ${DOMAIN}"
postconf -e "myorigin = \$mydomain"
postconf -e "inet_interfaces = loopback-only"
postconf -e "inet_protocols = ipv4"
postconf -e "mydestination = \$myhostname, localhost.\$mydomain, localhost"
postconf -e "mynetworks = 127.0.0.0/8"
postconf -e "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
postconf -e "smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination"
postconf -e "smtp_tls_security_level = may"
postconf -e "smtp_tls_CApath = /etc/ssl/certs"
postconf -e "smtpd_tls_security_level = none"
postconf -e "smtpd_milters = unix:/opendkim/opendkim.sock"
postconf -e "non_smtpd_milters = unix:/opendkim/opendkim.sock"
postconf -e "milter_default_action = accept"
postconf -e "milter_protocol = 6"
postconf -e "default_destination_concurrency_limit = 1"
postconf -e "smtp_destination_concurrency_limit = 1"
postconf -e "default_destination_rate_delay = 1s"
postconf -e "maximal_queue_lifetime = 1d"
postconf -e "bounce_queue_lifetime = 1d"
postconf -e "disable_vrfy_command = yes"
postconf -e "smtpd_helo_required = yes"

cat >"$APP_DIR/.env" <<EOF
DASHBOARD_USER=${DASH_USER}
DASHBOARD_PASSWORD=${DASH_PASS}
SRM_API_KEY=${API_KEY}
DB_PATH=${APP_DIR}/data/srm.sqlite3
SENDING_DOMAIN=${DOMAIN}
SENDING_IP=${IP}
FROM_EMAIL=${FROM_EMAIL}
DKIM_SELECTORS=srm
LOCAL_SMTP_HOST=127.0.0.1
LOCAL_SMTP_PORT=25
POSTFIX_LOG=/var/log/mail.log
INITIAL_HOURLY_LIMIT=2
MAX_HOURLY_LIMIT=100
MIN_HOURLY_LIMIT=1
INITIAL_DAILY_CAP=10
MAX_DAILY_CAP=2000
RAMP_MULTIPLIER=1.5
RAMP_MIN_SENT=10
WARNING_HARD_BOUNCE_RATE=0.02
PAUSE_HARD_BOUNCE_RATE=0.05
WARNING_COMPLAINT_RATE=0.001
PAUSE_COMPLAINT_RATE=0.003
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
EOF
chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"

cat >/etc/systemd/system/srm.service <<EOF
[Unit]
Description=SMTP Reputation Manager
After=network-online.target postfix.service opendkim.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${APP_DIR}
EnvironmentFile=${APP_DIR}/.env
ExecStart=${APP_DIR}/.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=${APP_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

# Allow the service account to read Postfix logs, but not to control Postfix.
usermod -aG adm "$SERVICE_USER" || true
systemctl daemon-reload
systemctl enable --now opendkim postfix srm

# Keep SSH access intact; no public SMTP listener is opened by this installer.
ufw allow OpenSSH >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

echo
echo "===== DNS RECORDS TO CREATE ====="
echo "A      ${MAIL_HOST}  -> ${IP}"
echo "PTR    ${IP}         -> ${MAIL_HOST}  (set this in your VPS provider panel)"
echo "TXT    ${DOMAIN}     -> v=spf1 ip4:${IP} -all"
echo "TXT    _dmarc.${DOMAIN} -> v=DMARC1; p=none; rua=mailto:dmarc@${DOMAIN}"
echo
echo "DKIM record (publish the full TXT value from this file):"
cat "${KEY_DIR}/srm.txt"
echo
echo "SRM dashboard is bound to 127.0.0.1:8000."
echo "From your PC, create an SSH tunnel: ssh -L 8000:127.0.0.1:8000 USER@SERVER_IP"
echo "Then open http://127.0.0.1:8000"
echo
echo "Check service: systemctl status srm postfix opendkim"
echo "Logs: journalctl -u srm -f ; tail -f /var/log/mail.log"
echo "IMPORTANT: ask your VPS provider to confirm outbound TCP/25 is unblocked before sending."
