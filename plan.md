# attune Plan

## Ideas To Explore

Highest IE number used: 14

### Deferred

- IE2: Add Cloudflare as a DNS provider so a zone moved to Cloudflare's name servers for
  Cloudflare Tunnel (mud IE85) stays under attune: reconcile `dnsZone` and `dnsRecordSet`
  specs through the Cloudflare API with an API token from the keychain, keeping the
  Tunnel's public hostname as an ordinary CNAME to `<tunnel-id>.cfargotunnel.com` and
  leaving `cloudflared` itself outside attune. Deferred: mud chose AWS with the zone
  staying on Azure (mud decision 2026-10-26), and revisits the Cloudflare shape only if
  the address cost starts to matter.

### Open
