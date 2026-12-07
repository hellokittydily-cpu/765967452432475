# SMTP Reputation Manager v2.0

Self-hosted Ubuntu control panel and paced queue for **real transactional messages**.
It extends the previous SRM dashboard and adds a local Postfix submission queue,
daily/hourly caps, a conservative daily ramp, OpenDKIM installation and a systemd service.

## What this does

- Installs Postfix as an **outbound-only local MTA** (SMTP listener bound to loopback).
- Creates a 2048-bit DKIM key and configures OpenDKIM signing.
- Checks SPF, DMARC, DKIM selector, PTR and forward-confirmed reverse DNS.
- Accepts one-recipient transactional messages through an authenticated API.
- Enforces a global queue limit: initial cap 10/day and 2/hour.
- Increases the daily cap by 50% at most once per day only if the previous day had at least
  10 real messages submitted and no hard-bounce/complaint event was registered.
- Pauses the queue if registered complaint/hard-bounce thresholds are exceeded.
- Sends Telegram alerts if configured.
- Reads common Postfix delivery log lines and records remote acceptance, deferral and permanent rejection.

## Critical limits / honest expectations

1. **Inbox placement cannot be guaranteed.** Gmail makes its own filtering decision.
2. `remote_accepted` means the receiving MX accepted the SMTP transaction; it does not mean Inbox.
3. No fake messages, opens, clicks, replies or fabricated customer activity are generated.
4. The ramp only progresses when your website sends real transactional events. If no real orders
   arrive, the cap does not grow. It is not safe to manufacture traffic just to advance a schedule.
5. The app can only control mail submitted through `/api/send`. If another script sends directly
   through Postfix or another SMTP service, it bypasses SRM's global queue limits.
6. Gmail does not provide a universal per-message spam-complaint webhook. Complaint metrics are
   only as complete as the feedback source you configure. Google Postmaster Tools is still needed.
7. Postfix logs show remote SMTP acceptance/rejection. Asynchronous DSNs and Gmail spam complaints
   require separate feedback handling; do not treat `status=sent` as Inbox delivery.
8. The installer does not open port 25 inbound and does not create mailboxes. It is intended for
   outbound sending only. Do not expose the dashboard publicly; use SSH tunnel or add HTTPS reverse proxy.
9. This project has not been tested against your eventual VPS provider or domain. Test with a
   small number of opted-in test/customer addresses first.

## Before buying the VPS

Ask the provider, in writing:
- Is outbound TCP port 25 permitted immediately after provisioning?
- Can I set a custom IPv4 PTR/rDNS record?
- Is the IP dedicated and not previously abused?
- Can I use a static IPv4 address for mail?

A dedicated IP alone does not guarantee Gmail acceptance. New IPs have no sending history.

## Installation (Ubuntu 22.04/24.04)

1. Buy an Ubuntu VPS with a dedicated IPv4 address and confirm outbound TCP/25 is allowed.
2. Upload/extract this project on the server.
3. Run:

   ```bash
   cd smtp_reputation_manager
   sudo bash install_ubuntu.sh
   ```

4. Enter:
   - the domain used in `From:` (e.g. `example.com` or a dedicated subdomain);
   - the VPS IPv4;
   - dashboard username/password;
   - a separate API key (at least 32 characters);
   - From address (e.g. `orders@example.com`);
   - mail hostname (default `mail.example.com`).

5. Add the DNS records printed by the installer:
   - `A mail.example.com -> VPS_IP`
   - `PTR VPS_IP -> mail.example.com` in the VPS provider control panel
   - SPF TXT on the sending domain: `v=spf1 ip4:VPS_IP -all`
   - DKIM TXT record at `srm._domainkey.example.com` using the full value in
     `/etc/opendkim/keys/example.com/srm.txt`
   - DMARC TXT at `_dmarc.example.com`: `v=DMARC1; p=none; rua=mailto:dmarc@example.com`

   **Do not publish a second SPF record** if the domain already has one. Merge all legitimate
   senders into one SPF record. If you send from other services, include them before `-all`.
   Use a monitored mailbox for DMARC reports before adding the `rua` address.

6. Set PTR at the VPS provider to the same hostname as the A record. The A record must resolve back
   to the exact sending IP.
7. Verify:
   ```bash
   systemctl status srm postfix opendkim
   sudo opendkim-testkey -d example.com -s srm -vvv
   sudo postconf -n
   ```
8. From your PC, open an SSH tunnel:
   ```bash
   ssh -L 8000:127.0.0.1:8000 USER@VPS_IP
   ```
   Open `http://127.0.0.1:8000` and log in with the dashboard credentials.
9. Click "Проверить сейчас". Do not start production sending until SPF, DKIM, DMARC, PTR and
   forward-confirmed reverse DNS are correct.

## Website integration

The API queues one real transactional message per request. Example in `examples/send_order.py`.
Set `SRM_API_KEY` in your website's server-side environment. Never put it in browser JavaScript.

Request:
```http
POST http://127.0.0.1:8000/api/send
X-SRM-API-Key: YOUR_SECRET
Content-Type: application/json
```

JSON:
```json
{
  "to": "customer@example.net",
  "subject": "Order confirmation",
  "text": "Your order has been received.",
  "html": "<p>Your order has been received.</p>"
}
```

The API accepts one recipient only and has no bulk/BCC interface. Call it only after a genuine
customer action/order. It returns a queue ID. A successful API response means queued, not delivered.

## Monitoring

- Dashboard: `http://127.0.0.1:8000` over SSH tunnel.
- Health endpoint: `GET /api/health` (Basic Auth).
- Queue endpoint: `GET /api/queue` (Basic Auth).
- Service logs: `journalctl -u srm -f`
- Postfix logs: `tail -f /var/log/mail.log`
- OpenDKIM: `journalctl -u opendkim -f`
- Test DNS/IP: dashboard button "Проверить сейчас".

Optional Telegram: add `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` to `/opt/smtp-reputation-manager/.env`,
then `sudo systemctl restart srm`.

## Safety controls

- Manual pause button stops the SRM queue.
- Daily/hourly caps apply to messages sent through SRM API.
- Hard bounce/complaint thresholds can automatically pause or reduce the rate when events are
  registered. For a self-hosted server, Postfix immediate permanent delivery failures are logged.
- A Postfix `status=sent` is remote SMTP acceptance only. It is not an Inbox receipt.
- If you observe blocks, unusual deferrals, rising bounces or complaints, pause and investigate.
  Do not rotate IPs/domains to evade filtering.

## Files

- `app.py` — FastAPI dashboard, queue, rate control, DNS/IP checks and events.
- `templates/dashboard.html` — web panel.
- `install_ubuntu.sh` — Ubuntu/Postfix/OpenDKIM/systemd installer.
- `.env.example` — configuration reference.
- `examples/send_order.py` — server-side website integration example.
