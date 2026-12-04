# Remote deployment (read-only by default) (Unraid + Cloudflare Tunnel)

This runs `icloud_helper.remote_server` on Unraid so claude.ai can use
icloud-helper as a custom connector, published through the Cloudflare Tunnel
that already runs on Unraid.  The local stdio server (`icloud_helper.mcp_server`,
ADR-013) is unchanged and keeps every tool.  The remote one is read-only and
exposes five tools: `list_messages`, `get_message_body`, `list_flagged_messages`,
`find_unsubscribe_links` and `get_attachment` (no `save_to`).  See ADR-018 and
ADR-019.

An optional sixth tool, `archive_inbox_messages`, moves INBOX mail to Archive
(IMAP MOVE only, never delete).  It is registered only when
`allow_remote_inbox_archive = true` in the remote `config.toml`; the default is
`false`.  To turn it off again, set the flag to `false` and restart the
container.  See ADR-020.

```
claude.ai ──https──> Cloudflare edge ──tunnel──> cloudflared on Unraid ──docker0──> 172.17.0.1:8765 (icloud-helper)
                     WAF: /mcp, /token, /register, /.well-known/*: Anthropic IPs only
                          /authorize, /auth/callback, /consent: open (your browser)
                          anything else: blocked
```

Every `<placeholder>` below is yours to fill.  Never commit a filled-in copy.
Cloudflare terminates TLS, so mail content passes through Cloudflare in
transit.

## 1. GitHub OAuth app

Create an OAuth app under your GitHub account (Settings > Developer settings >
OAuth Apps):

- Homepage URL: `https://<mcp.your-domain.example>`
- Authorization callback URL: `https://<mcp.your-domain.example>/auth/callback`

Note the client id.  Generate the client secret only in step 2, straight into
its file.  Your numeric user id is `gh api user --jq .id`.

## 2. Files on Unraid

Under `/mnt/user/appdata/icloud-helper` (or set `APPDATA`):

```
config.toml              remote copy, with allow_confirmed_actions = false
                         and allow_delete = false (defence in depth);
                         allow_remote_inbox_archive = false unless you
                         want the archive tool
policy.toml              copy of the local one
secrets/                 icloud_email, icloud_app_password  (mode 600)
secrets-runtime/         github_client_secret, jwt_signing_key
state/                   empty; the container creates mailcleaner.db
fastmcp/                 empty; encrypted OAuth client and token state
```

- `jwt_signing_key`: `openssl rand -base64 48 > secrets-runtime/jwt_signing_key`
- Make `secrets/`, `state/` and `fastmcp/` owned by uid 10001 (the container
  user): `chown -R 10001:10001 secrets state fastmcp && chmod 600 secrets/*`.
- Use a separate iCloud app-specific password for this host, so revoking it
  doesn't touch the Mac.

## 3. Networking

The container runs with `network_mode: bridge` and publishes port 8765 only on
the docker0 gateway address: `ports: ["172.17.0.1:8765:8765"]`.  The port is
not exposed on the LAN.  There is no external Docker network and no
`TUNNEL_NETWORK` setting.

Why not a container name or a LAN address:

- The Unraid cloudflared container is on the default bridge, which has no
  DNS, so `http://icloud-helper:8765` does not resolve.
- Container IPs on the bridge change when a container is recreated.
- 172.17.0.1 is the fixed docker0 gateway, reachable from any container on
  the default bridge.  docker-proxy binds to it again whenever icloud-helper
  starts.

Check the gateway address on your host before starting:

```
docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}'
```

If cloudflared runs with host networking instead, docker0 is a host interface,
so the same `http://172.17.0.1:8765` service URL works.  Alternatively publish
`ports: ["127.0.0.1:8765:8765"]` and point the tunnel at
`http://localhost:8765` in step 5.

## 4. Start it

From `deploy/unraid`, with Unraid's Compose Manager plugin or a shell:

```
docker compose up -d --build
docker compose logs -f icloud-helper
```

The log line should read `icloud-helper remote: read-only, 5 tools, allowed
GitHub login <you>`.  With `allow_remote_inbox_archive = true` it reads
`icloud-helper remote: read-only + INBOX to Archive move, 6 tools, ...` and a
WARNING line precedes it.

## 5. Tunnel route

In Cloudflare Zero Trust, open the existing tunnel's configuration and add a
public hostname: `<mcp.your-domain.example>` to service
`http://172.17.0.1:8765`.  Cloudflare creates the DNS record.  Do not use the
Unraid LAN IP: the port is not published there, so the tunnel returns 502.

## 6. WAF rules

Add the two custom rules in `deploy/cloudflare/waf-rules.txt` to the zone.
Check that zone-wide settings don't get in Claude's way: a per-IP rate limit
or Bot Fight Mode applied to this hostname can throttle or challenge
Anthropic's servers, since all Claude calls come from a few addresses.

## 7. Add the connector

claude.ai > Settings > Connectors > Add custom connector, URL
`https://<mcp.your-domain.example>/mcp`.  Sign in with GitHub and approve the
consent page.  Any other GitHub account gets a 401 on every call.

## Check after deploying

- `curl -s -o /dev/null -w '%{http_code}' -X POST https://<host>/mcp` from
  your own network returns 403 (WAF), not 401.
- A path outside the allowed list returns 403.
- In Claude, after signing in, `list_messages` returns mail.
- A second GitHub account is turned away.

## Kill switch (fastest first)

1. Remove the connector in claude.ai.
2. Delete the public hostname from the tunnel.
3. `docker compose down` on Unraid.
4. Replace `jwt_signing_key` and restart, which invalidates every issued token.
5. Revoke the host's iCloud app-specific password at account.apple.com.

## Not verified yet

- The Docker image has not been built here (no Docker daemon in the build
  environment).  WeasyPrint's Pango libraries are installed because
  `mcp_server` imports it.
- No live GitHub sign-in has been run against a real OAuth app.
- The WAF expressions follow Cloudflare's documented syntax but haven't been
  saved in a dashboard.
- Cloudflare's proxy ends a response that sends nothing for about 100 seconds
  on the Free plan.  The read tools normally answer well inside that.
