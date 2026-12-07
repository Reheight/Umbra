# Deploying Umbra with Coolify

One Docker Compose stack runs two services:

| Service | What it is | Reached at |
|---|---|---|
| `web` | Caddy serving the Umbra web edition, and proxying `/v1` (HTTP and WebSocket) to the relay | `https://<your domain>` through Coolify's proxy |
| `relay` | `umbra-relay`: mailboxes, proof of work, TURN/STUN and the media forwarder for calls | `/v1` through `web`; UDP ports straight on the host |

Both live on one domain. The web app's default relay is that domain, and desktop apps can use the same address (`https://<your domain>`) as a relay.

**No configuration is needed.** Every variable has a working default, and the relay finds the server's public IP address by itself at startup (it asks the public STUN servers of Cloudflare and Google which address its packets come from). The only things you choose are the domain and, for calls, the firewall.

## 1. Create the resource

1. In Coolify: **+ New → Resource → Docker Compose** (from this Git repository).
2. Build pack: **Docker Compose**, compose file `/docker-compose.yml`, base directory `/`.
3. On the **web** service, set the domain, for example `https://chat.example.org`. Coolify routes it to port 8080 (the compose file declares `SERVICE_FQDN_WEB_8080`) and gets the TLS certificate. Leave the **relay** service without a domain.
4. Deploy.

The domain must be **https**. Browsers only give the web edition its storage and crypto on a secure origin. If you leave the domain empty, Coolify makes up an `http://….sslip.io` one, which is fine for checking the relay with `curl` but not for using the app.

## 2. Environment variables (all optional)

| Variable | Default | What it does |
|---|---|---|
| `UMBRA_RELAY_PUBLIC_IP` | found by STUN | The server's public IP. Calls give it to clients for TURN and the media forwarder. Set it only if the server has several public addresses and you want a particular one. |
| `UMBRA_RELAY_NAME` | `umbra-relay` | Name shown to clients |
| `UMBRA_RELAY_POW_BITS` | `14` | Base proof-of-work difficulty per write |
| `UMBRA_RELAY_TTL_DAYS` | `14` | How long blobs are kept |
| `UMBRA_RELAY_MAX_MB` | `0` (no cap) | Storage cap; the oldest blobs go first |
| `UMBRA_RELAY_POLICY_URL` | empty | Link to your content and abuse policy |
| `UMBRA_RELAY_ADMIN_TOKEN` | empty (off) | Bearer token for `DELETE /v1/admin/blob/<envelope id>` (takedowns) |
| `UMBRA_RELAY_TRUSTED_PROXIES` | private ranges | Proxies whose `X-Forwarded-For` is believed (see below) |
| `UMBRA_RELAY_GATEWAY` | `true` | Forward the web app to other relays: plain `http://` ones (such as relays hosted from the desktop app), which an https page cannot open itself, and, for users who choose the "Through this site" route, `https://` ones too (over TLS, certificates checked). Only the relay API, only to public addresses. The far relays see this server's address instead of the user's |
| `UMBRA_RELAY_TURN_MIN_PORT` / `_MAX_PORT` | `49152` / `49407` | UDP range TURN relays from; it is published on the host as well |

The relay logs the address it uses at startup (`public address found by STUN`). If no STUN server answers, for example because outgoing UDP is blocked, it still starts and serves messages, but calls through TURN and the media forwarder stay off until you set `UMBRA_RELAY_PUBLIC_IP`.

Generate an admin token with `openssl rand -hex 32` if you want takedowns. Keep it in Coolify's secret variables.

## 3. Open the firewall (for calls)

Coolify's proxy handles 80 and 443, and messaging needs nothing more. Calls also need UDP straight to the host; Docker publishes these ports, but a cloud provider's firewall or security group must let them in:

| Port | Protocol | For |
|---|---|---|
| 3478 | UDP | TURN/STUN |
| 7701 | UDP | Media forwarder (calls of 7 or more people) |
| 49152–49407 | UDP | TURN relayed traffic (or your `UMBRA_RELAY_TURN_*_PORT` range) |

TURN here is UDP only. People on networks that block all UDP can message but not call.

## 4. Deploy and check

Deploy, then:

```sh
curl https://chat.example.org/v1/info     # the relay answers through Caddy
curl https://chat.example.org/v1/ip       # shows your own address, not a Docker one
```

If `/v1/ip` shows a `10.x`, `172.x` or `192.168.x` address, a proxy in front is not passing `X-Forwarded-For`. Check that Coolify's proxy (Traefik) reaches Caddy over a private network.

Open `https://chat.example.org` in a browser to use the web edition.

If the deploy fails with `port is already allocated`, another app on the server already uses that port. The web service publishes none under Coolify; for the UDP ports above, change the TURN range with `UMBRA_RELAY_TURN_MIN_PORT`/`_MAX_PORT`, or stop whatever else holds 3478 or 7701.

## Backups

The relay keeps everything in the `relay-data` volume (`/data/relay.db`). It only holds ciphertext that expires after the TTL, so losing it loses undelivered messages and nothing else. Back it up with Coolify's volume backups if you want to keep them.

Nobody's profile is on the server. Web edition users keep theirs in their own browser storage.

## How client addresses are handled

Clients reach the relay through Coolify's Traefik, then Caddy, so the relay's own connection always comes from a Docker address. `UMBRA_RELAY_TRUSTED_PROXIES` lists the ranges whose `X-Forwarded-For` the relay believes. It reads the header from the right and takes the first address that is not a trusted proxy. Addresses a client writes into the header itself are never used.

Never add a range that ordinary clients connect from. Then anyone could claim any address.

The relay only uses the client address for `/v1/ip` (a "what is my IP" helper) and for checking hop-node listings, and does not store it.

## What web edition users should know

- **By default their IP address is visible to the relays they use.** The desktop app routes relay traffic through a circuit of other members' devices or Tor. A browser cannot open the raw connections that needs. Instead, web users can send every relay connection through this server ("Through this site": the relays see the server, and **this server sees their address and which relays they use**), or open the app in Tor Browser and choose "Tor Browser". Users who need more should use the desktop app.
- **The server delivers the app's code on every visit.** Whoever controls the server could serve a changed app. Desktop installs are signed and update only when the user accepts.
- **Their data stays in their browser** (the origin-private file system, or IndexedDB). Everything in it is encrypted under their passphrase. Clearing site data deletes the profile, so they should save their recovery phrase or a backup.
- **Installing to the home screen** (iOS: Share → Add to Home Screen) keeps Safari from deleting the data after 7 days without a visit. It also gives the app its own icon and window.

## Without Coolify

```sh
docker compose up -d --build
```

Plain `docker compose` also loads `docker-compose.override.yml`, which publishes the web service on `127.0.0.1:8080` (Coolify uses only `docker-compose.yml`, so it publishes no web port and cannot clash with other apps on the server). Put any TLS reverse proxy in front of it. It must pass WebSockets and set `X-Forwarded-For`. If the proxy runs on another machine, set `UMBRA_WEB_PORT=8080` and let only that proxy reach it. Where Docker rewrites the source of published ports (Docker Desktop, or the userland proxy), every direct caller looks like a private address, so it could claim any address in `X-Forwarded-For`. Browsers require HTTPS for the web edition's storage and crypto, except on `localhost`.
