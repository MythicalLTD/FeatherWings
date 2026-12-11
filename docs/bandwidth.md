# Bandwidth: daily traffic, quotas and speed limits

Wings counts the network traffic of every server per UTC day, keeps it in its
local database (`wings.db`) for 100 days and enforces the transfer quota and
speed limit that the Panel sends with the server configuration.

## How traffic is counted

Every Docker stats reading carries the container's cumulative received (`rx`)
and sent (`tx`) bytes. Wings adds the difference between two readings to the
current UTC day and saves the totals every 30 seconds (and on shutdown).

- A container that restarts starts again at zero. Wings notices this when a
  counter goes down or the container's start time changes, and then counts the
  new value in full.
- The last readings are saved, so traffic while Wings itself was restarting is
  still counted once.
- When Wings first sees a container that has been running for more than two
  minutes, it only takes a baseline. Traffic from before the upgrade is not
  booked on the day of the upgrade.
- Servers in `host` network mode have no counters of their own and are neither
  counted nor limited.

## Configuration from the Panel

The server configuration may contain a `bandwidth` block. Panels that do not
send it get counting only, with no quota and no speed limit.

```json
"bandwidth": {
  "rate_limit_mbit": 100,
  "rate_limit_in_mbit": 0,
  "rate_limit_out_mbit": 50,
  "quota_bytes": 1099511627776,
  "quota_period": "month",
  "quota_count": "both",
  "quota_action": "throttle",
  "throttle_mbit": 10,
  "bonus_bytes": 107374182400,
  "bonus_period": "2026-12"
}
```

| Field | Meaning |
|---|---|
| `rate_limit_mbit` | Permanent speed limit in Mbit/s, in each direction. `0` for none. |
| `rate_limit_in_mbit` | Limit for traffic the server receives (its download). When above `0` it replaces `rate_limit_mbit` for that direction. |
| `rate_limit_out_mbit` | Limit for traffic the server sends (its upload). When above `0` it replaces `rate_limit_mbit` for that direction. |
| `quota_bytes` | Traffic allowed per period. `0` for none. |
| `quota_period` | `month` (calendar month, UTC) or `day` (UTC day). |
| `quota_count` | `both`, `in` (received by the server) or `out` (sent by the server). |
| `quota_action` | `notify` (the Panel tells the owner), `throttle` (limit to `throttle_mbit` until the period ends) or `stop` (stop the server; it cannot start again until the period ends). |
| `throttle_mbit` | Speed for the `throttle` action, in both directions. It only lowers a limit, never raises one. |
| `bonus_bytes` | Extra traffic added to `quota_bytes`, only in the period named by `bonus_period`. It ends by itself when that period ends. Ignored when `quota_bytes` is `0`. |
| `bonus_period` | The period the bonus is for: `YYYY-MM` for a monthly quota, `YYYY-MM-DD` for a daily one (UTC). |

## Speed limits

Limits are applied with `tc` inside the container's own network namespace: a
token bucket filter for traffic the server sends and an ingress policer for
traffic it receives. The rules disappear with the container, so nothing is left
on the host. The node needs:

- Linux with `tc` and `ip` (iproute2) and `nsenter` (util-linux) on the PATH of
  Wings;
- when Wings itself runs in a container, access to the host's Docker network
  namespaces (`/var/run/docker/netns`) and the `NET_ADMIN` and `SYS_ADMIN`
  capabilities.

When this is missing, traffic is still counted and the `stop` action still
works. `GET /api/servers/{server}/bandwidth` reports `rate_limit.supported:
false` when the commands are not there. When they are there but Wings cannot
enter the container's namespace or lacks a capability, `supported` stays `true`
and `rate_limit.error` gives the reason the limit could not be applied. `rate_limit.configured` and `rate_limit.active` give the
limit per direction as `in_mbit` and `out_mbit`.

A quota is a total per period; a speed limit is a ceiling at every moment. A
quota keeps the monthly bill predictable but lets a server use the full link
until it is used up. A speed limit protects the other servers on the node all the
time but never stops a server from moving a lot of data slowly. Both can be
combined, and the `throttle` action turns a used-up quota into a lower limit.

## API

| Endpoint | Answer |
|---|---|
| `GET /api/servers/{server}/bandwidth?days=30` | daily traffic of one server, the current period and the speed limit in place |
| `GET /api/system/bandwidth?days=30` | daily traffic of every server on the node, keyed by UUID (used by the Panel) |

`days` is 1 to 100. Days are UTC and days without traffic are left out.
