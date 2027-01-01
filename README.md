# Homelab Pulse

A live, animated map of your Proxmox homelab on one page, and it **figures out the lab by itself**. It
also **watches the lab for you**: it sends a push notification when something breaks or is about to.
Install it and it finds every node, VM and container, their IP addresses, and the services they run
(web apps, DNS, MQTT, databases…), then keeps checking that those services answer. Guests you create
later show up within a minute. You don't edit a config file.

![Desktop](docs/screenshots/desktop.png)

Every guest is a node on the map. Its outer ring fills with CPU (it glows when busy and turns amber
above 88 %), a thin second ring shows memory, small dots under its name show its services, and
particles stream along the links in proportion to real network traffic (indigo = in, white = out).
Around the map are panels for each Proxmox node (CPU history, RAM, storage, SMART health), the health
checks grouped by guest, last night's backups per guest, and a 24-hour activity feed. Tap any node
for details and 30-minute sparklines.

<p align="center"><img src="docs/screenshots/phone.png" width="280" alt="Phone layout"></p>

## Install

On a Proxmox VE host (9.x recommended; 8.x works with the caveat below), as root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/3g15h1/homelab-pulse/main/install.sh)"
```

The installer:

1. creates an unprivileged Debian 13 container (1 core, 512 MB, 4 GB, next free ID, DHCP, tagged `homelab-pulse`),
2. creates a Proxmox user `pulse@pve` with the built-in read-only role **PVEAuditor** and an API token
   `pulse@pve!ct<vmid>` for this container,
3. installs Pulse as a systemd service and prints its address and the **admin password** for the settings page.

Options: `--vmid`, `--storage`, `--bridge`, `--ip 192.168.1.60/24 --gw 192.168.1.1`, `--ref <tag>`,
`--dry-run` (prints every change and makes none). `install.sh --help` lists them all.

**Upgrade:** when a new release is out, the dashboard shows "↑ v1.x.y available". On **Settings → Updates**,
press **Upgrade**. It takes about a minute, keeps your settings and history, and goes back to the previous
version by itself if the new one doesn't start. Running the install command again does the same, and also
refreshes the self-healing gate on the host if you use it. It finds the container by its tag, keeps the
token, the CA and your settings, and keeps the previous version in `/opt/homelab-pulse.prev`.

Add it to a phone's home screen (Share → Add to Home Screen) and it opens like an app. `?embed` hides
the header and footer, for embedding in another dashboard such as a Home Assistant webpage card.

## How discovery works

```
every 5 s    node + guest stats from /cluster/resources and each node's status
every 60 s   guest IPs, SMART, backups (vzdump task logs), Proxmox task log
every 5 min  discovery: scan each running guest, identify what answers, update the checks
             (a guest that was just created or started is scanned 45 s later)
every 15 s   run the health checks, 8 at a time; a check turns red after 2 failures in a row
```

- **IP addresses** come from the Proxmox API: a container's live interfaces, the QEMU guest agent for
  VMs, or a static `ip=` / cloud-init address in the guest's config.
- **Scanning:** Pulse tries a TCP connection to about 30 common ports (22, 53, 80, 443, 1883, 3000,
  5432, 8000, 8080, 8123, 8443, 9000, 11434, 32400…) on each running guest's address, and ports 80/443 on
  the router. It scans **only the addresses Proxmox reports for your guests**, never the rest of your
  network.
- **Fingerprinting:** each open port gets one harmless look: an HTTP `GET /` (following at most one
  redirect to the same host), a TLS handshake (certificate name and expiry), a DNS query (and whether it
  blocks ads), or the greeting line of protocols like SSH. Pulse never logs in and never sends a form.
- **Recognising software:** the page title, `Server` header, certificate and port are matched against a
  list of common homelab software (Home Assistant, AdGuard Home, Pi-hole, Paperless-ngx, Nextcloud,
  Jellyfin, Plex, Immich, Grafana, Uptime Kuma, Portainer, Nginx Proxy Manager, Vaultwarden, Gitea,
  Frigate, Node-RED, Ollama, TrueNAS, Proxmox Backup Server and more). The best match becomes the guest's
  role and icon. Unknown web apps are labelled with their page title.
- Every recognised service gets a health check, except SSH. SSH is listed on the guest, but checking it
  every 15 s would fill sshd's log, so it isn't checked unless you add the check in `overrides.json`.
  Ports like Redis, PostgreSQL, MQTT and FTP are only connected to and never sent an HTTP request.
- A service has to be missing from **two scans in a row** before it is dropped, so a guest that reboots
  during a scan doesn't lose its checks. Checks for a stopped guest are paused (grey), not red.
- **Clusters:** every node gets its own hub on the map and its own panel. Guests move with migrations.
  Separate hosts that aren't in the cluster can be added too (see below).

## More than one Proxmox host

A **cluster** needs nothing extra: Pulse sees every node through any one of them. A **separate host**
(a second server that isn't in the cluster) is added once, from the host that runs Pulse:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/3g15h1/homelab-pulse/main/install.sh)" install.sh --add-host 192.168.1.70
```

Or paste the same details on **Settings → Proxmox hosts**: Pulse tests the connection before saving, and the
host appears without a restart. From the installer, this logs in to `root@192.168.1.70` over SSH once (it may ask for that host's root password). On that host it
creates the same read-only `pulse@pve` user (role **PVEAuditor**) and a token for this Pulse. It then copies
the token and that host's CA into the Pulse container. There's no SSH between the two hosts? Run the
installer with `--extra-host` on the other host instead. It prints a `pulse-host:…` line; pass that line
to `--add-host` in place of the IP.

- **On the dashboard** the other host is one more node: its own hub on the map, a panel, health checks,
  backups, early warnings and history, like a cluster node.
- **Same VMIDs on both hosts** are fine. Pulse keys guests per host, and shows each guest's real VMID.
  In `overrides.json`, name a guest on the other host as `<host>/<vmid>`, e.g. `"guests": {"gpu/100": {…}}`
  or `"hide_checks": ["gpu/100:22"]`.
- **Node names** stay as they are. If both hosts are called `pve`, the second one shows as `pve@<host>`.
- **If that host goes down,** its node shows offline and its guests' alerts are held, as for a cluster node.
  Pulse keeps working for everything else.
- **Self-healing** stays limited to the host the gate is installed on.
- `--label NAME` sets the name Pulse uses for the host (default: its node name). `--list-hosts` shows
  the hosts Pulse watches. `--remove-host NAME` disconnects one; the token on that host is kept, and the
  command prints how to delete it there.

## Alerts

Open **⚙ → Alerts & settings** (`/settings`) and sign in with the admin password the installer printed.
Pick where alerts go, press **Save & send test**, and you're done.

- **Webhook:** Pulse POSTs JSON `{title, message, severity, state, items, url, ts}` to any URL, with optional
  extra headers. In Home Assistant, a *Webhook* trigger plus a `notify.mobile_app_…` action puts it on your
  phone through the companion app.
- **ntfy:** push to an [ntfy](https://ntfy.sh) topic (ntfy.sh or your own server, optional access token).
  Critical alerts arrive with high priority, and tapping one opens the dashboard.
- **Discord:** a channel webhook URL (channel settings → Integrations → Webhooks). Messages are colour-coded.
- **Telegram:** a bot token from @BotFather and your chat ID (a user, group or `@channel`).
- **Gotify:** your server and an application token. Critical alerts get priority 8.
- **Pushover:** your user key and an application's API token. Critical alerts get high priority.
- **Email:** any SMTP server (STARTTLS, SSL/TLS or a plain local relay) and up to 10 recipients.

Turn on as many channels as you like; each one has a **Send test** button. Tokens and passwords are never
shown back in full. While the internet is down, the cloud channels (ntfy.sh, Discord, Telegram, Pushover)
are skipped. A webhook, or an ntfy, Gotify or mail server on your LAN, still gets the alert. A fix waiting
for approval has a **Run fix** button in Home Assistant and ntfy; the other channels link to the settings page.

What raises an alert (each can be switched off):

| Alert | When |
|---|---|
| Service down | a health check has failed for 3 minutes (adjustable) |
| Node offline | a Proxmox node drops out |
| Pulse can't reach Proxmox | the API has failed for 2 minutes |
| Guest stopped unexpectedly | a VM/container stopped and no stop/shutdown task explains it |
| Backup failed | the latest vzdump job on a node didn't finish OK |
| Early warning | see below |

How it behaves:
- **Recovery:** you get a "back after 12 min" message when a problem clears.
- **Grouping:** anything within 60 s becomes one message, so a host reboot is "12 services down on pve1", not 12 pings.
- **Quiet hours:** non-critical alerts are held and sent as one summary in the morning.
- **Mutes:** silence a check, a guest or a whole node for maintenance, for a while or until it recovers.
- **Reminders:** optional, while something stays broken.
- **Restarts:** alert state survives restarts and upgrades, so nothing is sent twice.

## Self-healing (optional)

When a check fails, Pulse can try a **first-response fix** before alerting you. For example, it can
restart the service or Docker container behind the check, reload nginx after a config test, or run
`ha core check` and then `ha core restart` on Home Assistant OS. Fixes are **recipes**: small JSON files
that ship with Pulse, come from the community, or that you write yourself. See
**[docs/recipes.md](docs/recipes.md)**.

<p align="center"><img src="docs/screenshots/healing.png" width="560" alt="Self-healing settings"></p>

**Turning it on gives Pulse limited, audited write access to your guests.** Here is how it's kept
narrow:
- **The gate.** A small gate script on the Proxmox host (`pulse-heal-gate`) is the only thing that runs
  fixes. Pulse reaches it with an SSH key that can do nothing else and only works from Pulse's IP.
- **Recipes on the host only.** The gate runs recipes stored on the host and nothing else. Commands
  are argument lists, never shell strings, and a safety check refuses anything destructive.
- **Limits.** Each recipe has its own hourly limit, and the whole lab has a budget (10 fixes an hour by
  default). Pulse's own container and anything in a deny list are never touched.
- **Logging.** Every request is logged on the host.

Setting it up:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/3g15h1/homelab-pulse/main/install.sh)" install.sh --enable-heal
```

It starts in **Dry run**, which logs what it would do and changes nothing. Watch the "Recent fixes" list
for a while, then choose **Ask first** (a "Run fix" button on the alert) or **Automatic** on
**Settings → Self-healing**.

Turning it off, from lightest to most complete:
- set the mode to *Off* on the settings page;
- `echo 0 > /etc/pulse-heal/enabled` on the host (the kill switch);
- `install.sh --disable-heal`, which removes the key and the gate.

## Early warnings

Problems that aren't outages yet. They show in an **Attention** strip on the dashboard and can alert too:

| Warning | Default |
|---|---|
| Storage filling up | full within 30 days at the current rate (critical: 7), or above 85 % (critical: 95 %) |
| Certificate expiring | any TLS check within 21 days (critical: 7) |
| SSD wear / SMART | 80 % worn (critical: 90 %); SMART not passing |
| Guest without a recent backup | no successful backup in 48 h (guests in a backup job) |
| Node memory high | above 90 % for 15 minutes |
| Container disk filling up | above 90 % (critical: 97 %) |
| VM disk filling up (guest agent) | above 90 % (critical: 97 %) |

The storage forecast uses **Proxmox's own history** (its RRD database), so it works from the first minute.
It only warns about a steady trend, not a one-off copy.

## History

- **Graphs:** each guest's and node's drawer has **Live · Day · Week · Month · Year**. Live is the last
  30 minutes; the longer ranges come straight from Proxmox, which keeps a year of data.
- **Uptime:** every health check shows uptime for 24 h, 7 d and 30 d.
- **Survives restarts:** check results (90 days), the activity feed (30 days), alert state and settings are
  kept in a small SQLite file, `/var/lib/homelab-pulse/pulse.db`.

## Who can see the dashboard

Out of the box the dashboard is open to anyone who can reach Pulse, and changing settings needs the
admin password. On **Settings → Access** you can lock the dashboard too:

- **Dashboard needs a sign-in:** visitors get a sign-in page. The admin password works there, and so does an
  optional **viewer password**, which opens the dashboard but never the settings. Use it for family or a shared screen.
- **View links:** for a wall tablet or a Home Assistant *webpage* card, where cookies don't work. A link carries
  its own token, can only view, shows when it was last used, and can be revoked. Add `?embed` to hide the header.
  Treat a link like a password: anyone who has it can see the dashboard.
- **Login proxy (single sign-on):** behind Authelia, Authentik or oauth2-proxy, Pulse can trust the user header
  the proxy sends (default `Remote-User`). It only trusts it from the proxy addresses you list. Users you name
  can also change settings; everyone else the proxy lets in can only view. Make sure Pulse is reachable only
  through the proxy.
- **Under a sub-path:** all pages use relative links, so a proxy can serve Pulse at e.g. `https://example.org/pulse/`.
  The proxy must strip the prefix: for nginx, `location /pulse/ { proxy_pass http://192.168.1.60/; proxy_buffering off; }`.
  Turning buffering off keeps the live updates flowing.

`/healthz` stays open for uptime monitors. Behind a sign-in it only says whether each part is OK, without error details.

## Settings page and admin password

Changing anything on `/settings` needs the admin password (or a login-proxy user you made an admin).
- **Storage:** the password is stored hashed (PBKDF2), and a sign-in lasts 30 days.
- **Secrets:** tokens, passwords, the Discord webhook URL and webhook headers are never shown back in full.
- **Attempts:** sign-ins are limited to 5 a minute.
- **Forgotten password:** in the Pulse container, run `homelab-pulse-passwd` (or `homelab-pulse-passwd --generate`).
- **Upgrading from 1.0:** the installer creates a password and prints it.
- **Seeing it again:** `install.sh --show-password`.

## Fine-tuning

Discovery needs no help, but you can steer it.

**Proxmox tags on a guest** (Datacenter → guest → Summary → Tags):

| Tag | Effect |
|---|---|
| `pulse-ignore` | Hide the guest completely |
| `pulse-noscan` | Show the guest but don't scan it |
| `pulse-role-shared-ai` | Role text ("shared ai"; dashes become spaces) |
| `pulse-icon-brain` | Icon (home, shield, doc, film, photo, chart, database, terminal, code, lock, flow, radio, sync, disk, cube, globe, camera, brain, chat, key, flask, spark, pulse, box) |
| `pulse-ip-192-168-1-50` | Address to use (dots as dashes) |

**`/etc/homelab-pulse/overrides.json`** in the container, for anything tags can't say. All keys are
optional. See `overrides.example.json`:

```json
{
  "internet": {"host": "1.1.1.1", "port": 443},
  "router": {"name": "Router", "ip": "192.168.1.1"},
  "scan": {"ports_add": [8384], "ports_remove": [21]},
  "guests": {"103": {"role": "Home Assistant", "icon": "home", "ip": "192.168.1.13"}},
  "checks": [{"id": "public-cert", "name": "Public HTTPS", "kind": "tls", "host": "192.168.1.11",
              "port": 443, "sni": "home.example.org", "target": 101}],
  "hide_checks": ["101:22"]
}
```

`internet: false` turns the Internet check off. `checks` adds a check (kinds `tcp`, `http`, `tls`, `dns`).
One whose `target` and port match a discovered check replaces it. Use that for a fully verified TLS check
with the right server name. `hide_checks` removes checks by id (`<vmid>:<port>`). The file is re-read
every minute. A mistake in it shows on the dashboard and doesn't stop discovery.

Precedence: guest tags, then `overrides.json`, then discovery, then a guess from the guest's name.

## Configuration

`/etc/homelab-pulse/env` (see `env.example`): `PULSE_PVE` (`live` or `demo`), `PULSE_PVE_HOST`,
`PULSE_PVE_PORT`, `PULSE_PVE_TOKEN_FILE`, `PULSE_PVE_CA`, `PULSE_PVE_TLS_NAME` (rarely needed),
`PULSE_PVE_HOSTS_DIR` (separate hosts, default `/etc/homelab-pulse/hosts`, written by `--add-host`),
`PULSE_OVERRIDES`, `PULSE_DB`, `PULSE_ADMIN_PASSWORD_FILE`, `PULSE_PUBLIC_URL` (the link used in
notifications), `PULSE_PORT`, `PULSE_BIND`, `PULSE_LOG`. Restart after editing:
`systemctl restart homelab-pulse`.

Routes: `/` UI, `/settings`, `/login`, `/api/state` JSON snapshot, `/api/stream` Server-Sent Events,
`/api/history/<vmid|node>`, `/api/rrd/<vmid|node>?range=day|week|month|year`, `/api/uptime`,
`/healthz` (503 when Proxmox, the checks or discovery are failing). The settings API (`/api/settings`, `/api/mutes`,
`/api/test-notify`, …) needs a signed-in session and the `X-Pulse-Request: 1` header.

## Try it without Proxmox

```bash
git clone https://github.com/3g15h1/homelab-pulse && cd homelab-pulse
PULSE_PORT=8765 python3 pulse/server.py     # demo mode: a two-node cluster + a separate host (settings password: demo)
```

Python 3.11+ standard library only. There's nothing to `pip install`.

## Manual install (any Debian/Ubuntu box)

1. On a Proxmox node:
   `pveum user add pulse@pve && pveum acl modify / --users pulse@pve --roles PVEAuditor && pveum user token add pulse@pve dash --privsep 0`
2. On the box: copy `pulse/` to `/opt/homelab-pulse/pulse`, `homelab-pulse.service` to `/etc/systemd/system/`,
   and create a `pulse` system user.
3. Put `pulse@pve!dash=<secret>` in `/etc/homelab-pulse/pve-token` (mode 640, group pulse), copy the node's
   `/etc/pve/pve-root-ca.pem` to `/etc/homelab-pulse/pve-ca.pem`, and write `/etc/homelab-pulse/env` from
   `env.example` with `PULSE_PVE=live` and `PULSE_PVE_HOST=<node IP>`.
4. `systemctl daemon-reload && systemctl enable --now homelab-pulse`
5. Optional, a separate host: on it, create the same user and a token. Then put
   `{"label": "gpu", "slot": 1, "host": "<its IP>", "token": "pulse@pve!<id>=<secret>"}` in
   `/etc/homelab-pulse/hosts/gpu.json` (mode 640, group pulse) and that host's CA in `gpu-ca.pem` next to it.
   Give every host its own `slot` number and never reuse one: guests are keyed by it.

## AI assistants (MCP)

Pulse has a built-in [MCP](https://modelcontextprotocol.io) server, so an AI assistant can answer questions
about the lab from the same live data as the dashboard: "is anything down?", "when did the last backup of
nextcloud run?", "which disk is filling up?".

- **Address:** `http://<pulse>/mcp` (Streamable HTTP). Add it as an HTTP MCP server in your assistant.
- **Tools** (all read-only): `lab_overview`, `list_guests`, `guest_details`, `health_checks`, `alerts`,
  `backups`, `recent_events`, `storage_and_disks`. Nothing an assistant does through them can change the lab.
- **Access:** the same rule as the dashboard. If the dashboard is open, so are the tools. If it needs a sign-in,
  create a view link (Settings → Access) and give the assistant its token as `Authorization: Bearer <token>`.

Example for an assistant that reads an MCP config file:

```json
{"mcpServers": {"homelab-pulse": {"type": "http", "url": "http://192.168.1.60/mcp"}}}
```

## Security and privacy

- **Read-only.** The token has the PVEAuditor role. Pulse can see the lab but can't change anything.
  Revoke it on its own with `pveum user token remove pulse@pve ct<vmid>`.
- **It port-scans your guests**, as described above, plus all TCP ports every 6 hours to notice new ones, and only
  the addresses Proxmox reports for them. Tag
  a guest `pulse-noscan` to opt it out.
- **It checks sign-ins without trying any.** Every 5 minutes each web page on your guests gets a plain GET, to
  notice one that stops asking for a sign-in. No password is ever sent.
- **The dashboard is open unless you turn on a sign-in** (see "Who can see the dashboard"). Open, anyone who can
  reach it sees guest names, addresses, services and backup state. Even with a sign-in, prefer your LAN, a VPN
  such as Tailscale, or a login proxy over exposing Pulse to the internet directly.
- Nothing leaves your network except the Internet check (a TCP connect to 1.1.1.1:443, which you can turn off),
  the alerts you configure, and the update check: twice a day it asks GitHub's API for the latest Pulse
  release, sending nothing about your lab. Turn it off on Settings → Updates.
- Text taken from scanned services (page titles, headers) is shortened and always shown escaped.

**Proxmox VE 8:** reading a VM's addresses through the guest agent needs `VM.Monitor`, which the
read-only role doesn't have on PVE 8. Containers are unaffected. Give VMs a static IP or a `pulse-ip-…` tag.

## Uninstall

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/3g15h1/homelab-pulse/main/uninstall.sh)"
```

This destroys the container and its API token (`pulse@pve!ct<vmid>`). The `pulse@pve` user goes too,
unless another Pulse install still uses it.

## Development

```bash
python3 -m unittest discover -s tests -t .
```

`pulse/heal.py` and `heal/pulse-heal-gate` are self-healing (shared rules in `pulse/recipes.py`, recipes in
`recipes/`), `pulse/alerts.py` is the alert state machine, `pulse/early.py` the early warnings, `pulse/notify.py` delivery,
`pulse/store.py` the SQLite history, `pulse/discover.py` the discovery pipeline, `pulse/catalog.py` the list of recognised software and
scanned ports, `pulse/collect.py` the polling and the snapshot, `pulse/demo.py` the simulated cluster.
New software to recognise is usually a single line in `catalog.RULES`.

## License

MIT
