# Private networks (FeatherProxy)

[FeatherProxy](https://github.com/MythicalLTD/FeatherProxy) is an agent that
runs next to Wings on every node. It builds a WireGuard mesh between nodes and
gives servers private addresses and internal names (`lobby.mc.internal`) so
they can talk to each other without exposing ports. The Panel decides which
servers belong to which network; Wings connects each server's container when
it is created.

## Configuration

```yaml
featherproxy:
  enabled: true
  url: http://127.0.0.1:8443            # the agent's API
  config_file: /etc/featherproxy/config.yml  # api.token is read from here
  token: ""                             # set to skip reading config_file
  timeout: 5                            # seconds per request to the agent
  required: false                       # true: a server fails to start when the agent is down
```

## What Wings does

- **Create / start**: Wings recreates the container on every start. Before
  creating it, Wings calls `GET /api/v1/servers/{uuid}` on the agent. For a
  server with networks it adds the returned `FEATHERPROXY_*` variables
  (replacing variables of the same name), puts the agent's resolvers in front
  of `docker.network.dns`, creates the container and calls
  `POST /api/v1/servers/{uuid}/attach`, so the container is on its private
  networks with its fixed address before it starts.
- **Delete**: `DELETE /api/v1/servers/{uuid}` detaches the container. The
  agent also follows Docker events, so a missed call is repaired by the agent.
- **Agent down**: the server starts without private networks and a warning is
  logged, unless `required: true`.

## Panel access

The agent listens on localhost; the Panel reaches it through Wings with the
node token:

| Method | Wings route | Agent route |
| --- | --- | --- |
| GET | `/api/featherproxy/system` | `/api/v1/system` (mesh public key, node id, capabilities) |
| GET/PUT | `/api/featherproxy/topology` | `/api/v1/topology` |
| GET | `/api/featherproxy/peers`, `/networks`, `/proxies` | same |
| GET/DELETE | `/api/featherproxy/servers/{uuid}` | same |
| POST | `/api/featherproxy/servers/{uuid}/attach` | same |

Other paths answer 404. `/api/system` lists `private_networks` when the agent
answers.

## Testing

`scripts/featherproxy-e2e.sh path/to/featherproxy` starts two
Docker-in-Docker nodes with the agent, lets Wings create servers on both and
checks attachment, variables, DNS, traffic by name across nodes, isolation of
non-members and reattachment after the container is recreated.
