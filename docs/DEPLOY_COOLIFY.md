# Deploying Umbra with Coolify

One Docker Compose stack runs two services:

| Service | What it is | Reached at |
|---|---|---|
| `web` | Caddy serving the Umbra web edition, and proxying `/v1` (HTTP and WebSocket) to the relay | `https://<your domain>` through Coolify's proxy |
| `relay` | `umbra-relay`: mailboxes, proof of work, TURN/STUN and the media forwarder for calls | `/v1` through `web`; UDP ports straight on the host |

Both live on one domain. The web app's default relay is that domain, and desktop apps can use the same address (`https://<your domain>`) as a relay.

## 1. Create the resource

1. In Coolify: **+ New → Resource → Docker Compose** (from this Git repository).
2. Build pack: **Docker Compose**, compose file `/docker-compose.yml`, base directory `/`.
3. On the **web** service, set the domain, for example `https://chat.example.org`. Coolify routes it to port 8080 (the compose file declares `SERVICE_FQDN_WEB_8080`) and gets the TLS certificate. Leave the **relay** service without a domain.
4. Remove the `ports:` entry of the `web` service, or leave it if port 8080 is free on the host and you also want plain HTTP there. Coolify does not need it.

## 2. Environment variables

| Variable | Needed | Default | What it does |
|---|---|---|---|
| `UMBRA_RELAY_PUBLIC_IP` | **yes** | none | The server's public IP. Calls give it to clients for TURN and the media forwarder. |
| `UMBRA_RELAY_NAME` | no | `umbra-relay` | Name shown to clients |
| `UMBRA_RELAY_POW_BITS` | no | `14` | Base proof-of-work difficulty per write |
| `UMBRA_RELAY_TTL_DAYS` | no | `14` | How long blobs are kept |
| `UMBRA_RELAY_MAX_MB` | no | `0` (no cap) | Storage cap; the oldest blobs go first |
| `UMBRA_RELAY_POLICY_URL` | no | empty | Link to your content and abuse policy |
| `UMBRA_RELAY_ADMIN_TOKEN` | no | empty (off) | Bearer token for `DELETE /v1/admin/blob/<envelope id>` (takedowns) |
| `UMBRA_RELAY_TRUSTED_PROXIES` | no | private ranges | Proxies whose `X-Forwarded-For` is believed (see below) |
| `UMBRA_RELAY_TURN_MIN_PORT` / `_MAX_PORT` | no | `49152` / `49407` | UDP range TURN relays from; it is published on the host as well |

Generate an admin token with `openssl rand -hex 32` if you want takedowns. Keep it in Coolify's secret variables.

## 3. Open the firewall

Coolify's proxy handles 80 and 443. Calls also need UDP straight to the host:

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

## Backups

The relay keeps everything in the `relay-data` volume (`/data/relay.db`). It only holds ciphertext that expires after the TTL, so losing it loses undelivered messages and nothing else. Back it up with Coolify's volume backups if you want to keep them.

Nobody's profile is on the server. Web edition users keep theirs in their own browser storage.

## How client addresses are handled

Clients reach the relay through Coolify's Traefik, then Caddy, so the relay's own connection always comes from a Docker address. `UMBRA_RELAY_TRUSTED_PROXIES` lists the ranges whose `X-Forwarded-For` the relay believes. It reads the header from the right and takes the first address that is not a trusted proxy. Addresses a client writes into the header itself are never used.

Never add a range that ordinary clients connect from. Then anyone could claim any address.

The relay only uses the client address for `/v1/ip` (a "what is my IP" helper) and for checking hop-node listings, and does not store it.

## What web edition users should know

- **Their IP address is visible to the relay.** The desktop app routes relay traffic through a circuit of other members' devices. A browser cannot open the raw connections that needs. Users who need that protection should use the desktop app.
- **The server delivers the app's code on every visit.** Whoever controls the server could serve a changed app. Desktop installs are signed and update only when the user accepts.
- **Their data stays in their browser** (the origin-private file system, or IndexedDB). Everything in it is encrypted under their passphrase. Clearing site data deletes the profile, so they should save their recovery phrase or a backup.
- **Installing to the home screen** (iOS: Share → Add to Home Screen) keeps Safari from deleting the data after 7 days without a visit. It also gives the app its own icon and window.

## Without Coolify

```sh
UMBRA_RELAY_PUBLIC_IP=203.0.113.10 docker compose up -d --build
```

Then put any TLS reverse proxy in front of port 8080. It must pass WebSockets and set `X-Forwarded-For`. Let only that proxy reach port 8080 (for example `UMBRA_WEB_PORT=127.0.0.1:8080`). Where Docker rewrites the source of published ports (Docker Desktop, or the userland proxy), every direct caller looks like a private address, so it could claim any address in `X-Forwarded-For`. Browsers require HTTPS for the web edition's storage and crypto, except on `localhost`.
