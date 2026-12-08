# aegis-status

A **read-only status dashboard for a node or server**: one collector, two views. Python 3 standard library only, no sudo, nothing to install.

- `aegis-status`: a terminal dashboard (once, `--watch 5`, or `--json`)
- `aegis-web`: a tiny web page (auto-refreshing) that binds only to this machine's Tailscale/Headscale address and refuses to listen on all interfaces

I wrote it to keep an eye on a home server that runs a Bitcoin node, a Monero node and a pile of Docker services, without handing a monitoring agent a control surface. It started as a shell script and was rebuilt with Grok into a collector with timeouts on every probe, and then scrubbed into this generic version.

*Built with Grok.*

## What it checks

CPU (total and per core), load, memory and swap, uptime, every real disk, temperatures and fans (`sensors`), GPU, top processes. If present on the host it also checks: **Bitcoin Core** (service, RPC, sync state, peers), **electrs**, **Monero** (`monerod` service and RPC sync), **Docker** (every container's state, health and restarts, plus the ones you declare as expected), **Tailscale/Headscale** (connection, peers, exit node), Caddy, Tor and OpenSMTPD. Then network (interfaces, route, DNS, internet), **ports open to the LAN or internet** (flagging unexpected ones), failed systemd units, pending apt updates and reboot-required, and recent journal errors. Sections for software that is not installed are skipped.

## Safety properties

- Never restarts or changes anything. There are no buttons.
- Never uses sudo. Never reads `.env` files, wallets, keys, cookies, or container environment variables.
- Docker is read through `docker inspect --format` with a fixed field list (name, state, health, restarts, image), so environment variables and labels never leave Docker.
- Process *names* only, never command lines. `password=` and `token=`-style text in journal lines is masked.
- Every probe has a timeout. Anything missing shows as a red or grey row instead of crashing.
- `aegis-web` refuses to bind to `0.0.0.0` or the LAN.

## Run

```sh
git clone https://github.com/xyogism/aegis-status
cd aegis-status
./aegis-status --no-wait        # one run
./aegis-status --watch 5        # refresh every 5 s
./aegis-status --json           # machine-readable snapshot
./aegis-web --host 127.0.0.1    # web view (default: your tailnet IPv4, port 8787)
```

To run the web view in the background as a user service, copy `aegis-web`, `aegis_collector.py` to `~/bin/`, `aegis-web.service` to `~/.config/systemd/user/`, then `systemctl --user enable --now aegis-web`.

## Configure

Optional. Copy [`config.example.json`](config.example.json) to `~/.config/aegis-status/config.json` (or point `AEGIS_STATUS_CONFIG` at it):

```json
{
  "title": "MY NODE",
  "containers": [["BTCPay", "btcpay-btcpayserver-1"], ["Ntfy", "ntfy"]],
  "expected_lan_ports": {"18080": "monerod peers", "41641": "Tailscale"},
  "system_units": [],
  "user_units": [],
  "services": ["headscale.service"]
}
```

Environment: `AEGIS_WEB_HOST`, `AEGIS_WEB_PORT` (8787), `AEGIS_WEB_REFRESH` (10 s), `AEGIS_WEB_CACHE` (5 s), `AEGIS_TITLE`.

## Test

```sh
python3 -m unittest discover -s tests
```

## License

MIT
