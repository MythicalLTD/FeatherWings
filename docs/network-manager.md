# FeatherWings Network Manager

The Network Manager is the node-level coordinator for host discovery, protected infrastructure listeners, allocation preflight, public endpoint identity, and transactional integrations with the existing FeatherProxy agent.

## Invariants

- Public address, hostname, protocol, and port form an endpoint's external identity.
- Internal targets, routes, relay choices, and overlay addresses may change only through an approved transaction.
- Existing public endpoint identities cannot be changed or removed implicitly.
- Protected infrastructure ports cannot be removed or reassigned by normal reconciliation.
- Reservations are checked for collisions, including wildcard bind addresses and IPv4/IPv6 family behavior.
- Discovery never writes routes, links, tunnels, firewall rules, Docker configuration, or DNS records.

## Protected listeners

Wings registers its active API listener, SFTP listener, and enabled FastDL listener from the loaded configuration. Additional host listeners can be reserved in `system.network_manager.protected_ports`:

```yaml
system:
  network_manager:
    protected_ports:
      - name: metrics-exporter
        address: 127.0.0.1
        port: 9100
        protocol: tcp
        owner: node-monitoring
```

Previously persisted custom reservations are retained when removed from YAML, and changing or removing them is rejected until an explicit migration workflow exists. Built-in Wings listeners are handled separately: their reservations are re-derived from the active startup configuration. When an API, SFTP, FastDL, metrics, auto-TLS challenge, or pprof binding moves or is disabled, stale built-in reservations are removed after restart and only the currently configured bindings remain protected.

## Allocation conflicts

The manager converts each server host mapping into TCP and UDP bindings and compares them with protected listeners. Wings API, SFTP, FastDL, configured infrastructure ports, and every active FeatherProxy L4 listener are protected. New server creation and remote server-configuration synchronization are rejected with HTTP 409 when they introduce a protected-port conflict. New FeatherProxy listeners are also checked against existing server allocations before topology apply. When Linux socket inventory is available, new listeners are also checked against already-bound host sockets, excluding listeners owned by the current FeatherProxy topology. Existing legacy conflicts are reported in node status and logs but do not prevent unrelated configuration updates.

## Host inventory

On Linux, the read-only inspector gathers interface metadata, IPv4/IPv6 addresses, TCP/UDP listening sockets, routes, policy-routing rules, available firewall tools, iptables compatibility mode, active UFW/firewalld state, IPv4/IPv6 kernel forwarding flags, and Docker network/subnet metadata. Docker network inspection is batched. Host inventory is cached for five seconds and concurrent readers share the same in-flight scan. A background monitor rechecks host and FeatherProxy state every 30 seconds and logs only material state changes; it is read-only.

FeatherProxy status is included when the agent is configured. The snapshot reports version, node identity, WireGuard mode, revision, capabilities, networks, and peers. It does not duplicate or directly mutate the agent's WireGuard interfaces.

## Managed virtual links and addresses

The Linux link driver manages only virtual `bridge`, `dummy`, and `vlan` interfaces tagged with the `featherwings-nm:<id>` interface alias. It can configure MTU, administrative state, VLAN parent/ID, and static IP prefixes on those owned links. It will not rename, enslave, bring down, or reconfigure physical host interfaces; it also refuses to delete a bridge that has attached ports it does not explicitly own. A VLAN's parent must be an existing host interface, not another Network Manager-created link.

Link removal or recreation requires explicit approval (`link:<id>`); managed address removal/change requires `address:<id>`. Routes can reference a virtual link created in the same transaction. The coordinator applies drivers in dependency order: Linux virtual links, Docker networks, IP forwarding, Linux routes/policy rules, nftables, and finally FeatherProxy. All driver preflights still complete before the first mutation. A route may reference a Docker bridge created in the same transaction when the network explicitly sets `com.docker.network.bridge.name`; implicit Docker-generated bridge names cannot be referenced safely in a preflight plan.

## Managed routes and policy routing

The Linux iproute driver manages only explicit routes and policy rules in reserved namespaces: routing tables 10000–19999, rule priorities 10000–19999, and route protocol marker 241. A default route is allowed only inside an isolated reserved table; the host main, default, and local routing tables are never modified. The driver refuses to take over an occupied reserved table or priority and verifies that live managed state matches the persisted contract before applying a change. Removing a route or policy rule requires explicit approval such as route:ID or rule:ID.

Example contract fragment:

```json
{
  "managed_routes": [{"id":"private-mesh","destination":"10.80.0.0/16","gateway":"10.80.0.1","device":"wg0","table":10080,"metric":100}],
  "managed_rules": [{"id":"mesh-source","family":4,"priority":10080,"source":"10.80.0.0/16","table":10080}]
}
```

## Managed nftables firewall and destination NAT

Network Manager owns only the "inet featherwings_nm" table. Firewall rules are placed in dedicated input, forward, or output base chains; inbound port forwards use a dedicated prerouting NAT chain and add a matching forward-chain accept rule. Applying a change validates an nftables batch and publishes it as one transaction. The driver never flushes the global ruleset and never edits UFW, firewalld, Docker, or allocation-firewall chains. Existing host firewall policies may still reject traffic after a Network Manager accept rule; operators must keep the system firewall's own forwarding policy consistent. DNAT is rejected unless the corresponding kernel forwarding sysctl is already enabled or explicitly set to true in the contract's `managed_forwarding` policy.

The table carries an ownership marker and contract fingerprint. The driver rejects an unowned table, unexpected chains/rules, or a stale fingerprint before replacement. New v2 tables also carry a semantic seal over each installed rule expression, chain membership, and per-chain evaluation order. Existing v1 tables retain their legacy contract, chain, and comment checks and are replaced by sealed v2 tables on the next managed mutation. Rule removals or changes require explicit approvals (firewall:ID or nat:ID). Inbound DNAT and outbound SNAT/masquerade are supported inside the dedicated Network Manager table. SNAT rules require a source or destination CIDR and an explicit output interface. SNAT does not implicitly accept traffic in the forward filter chain; declare a matching firewall forward rule when traffic should be permitted. The manager does not configure an upstream router.

## Managed Docker networks

Docker networks are managed through the shared Docker Engine client already used by Wings. A contract declares each network by a stable manager ID, name, driver, IPv6/internal/attachable flags, IPAM ranges, options, and user labels. Container attachments use full 64-character lowercase hexadecimal Docker container IDs and optional static IPv4/IPv6 addresses.

The driver adds reserved ownership labels to every network it creates. It refuses to adopt a same-name network without those labels, detects drift before applying, verifies that every connected container is represented in the contract, and never disconnects an untracked endpoint or force-removes a network. Network configuration changes are replacements because Docker does not provide in-place mutation for those properties; they require explicit approval using `docker-network:<id>`. If a route references the network's explicit `com.docker.network.bridge.name`, drain or move that route in a separate transaction before replacing or removing the Docker network. Removing or changing an attachment requires `docker-attachment:<id>`. Container IDs in `managed_docker_attachments` must be full 64-character lowercase hexadecimal IDs; abbreviated IDs are rejected because Docker inventory returns canonical full IDs. Docker Engine errors or missing clients fail closed for changes while leaving read-only inventory available.

Example contract fragment:

```json
{
  "managed_docker_networks": [
    {
      "id": "game-private",
      "name": "featherpanel-game-private",
      "driver": "bridge",
      "enable_ipv6": false,
      "internal": true,
      "ipam": [{"subnet": "10.80.0.0/16", "gateway": "10.80.0.1"}]
    }
  ],
  "managed_docker_attachments": [
    {
      "id": "game-server-a",
      "network_id": "game-private",
      "container_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "ipv4": "10.80.0.10"
    }
  ]
}
```

## Transaction model

Host-mutating backends implement `Driver` with `Plan`, `Preflight`, `Apply`, `HealthCheck`, and `Rollback`. Every preflight completes before the first mutation. Drivers are applied in deterministic order; health checks run before the endpoint contract is committed. On failure, completed operations (including a partially applied failing driver that supplies a rollback token) are rolled back in reverse order.

The FeatherProxy topology driver is registered at Wings startup. The Panel-facing `GET /api/featherproxy/{path}`, `PUT /api/featherproxy/topology`, `POST /api/featherproxy/servers/{uuid}/attach`, and `DELETE /api/featherproxy/servers/{uuid}` operations are forwarded through Wings; topology PUT is intercepted and routed transactionally through the Network Manager. It verifies the live revision before applying, preserves peer public keys and public endpoints, network subnets and assigned server IPs, and public L4 listener identities. Internal mesh addresses, relay selection, keepalive, private proxy targets, and routing policy may change within those invariants.

FeatherProxy rollback restores the previous topology contents under a new monotonically increasing revision, then updates the persisted contract to the revision confirmed by the agent. If the agent cannot confirm rollback, the manager reports the error and does not claim that the node is synchronized. An in-flight journal is persisted before the first driver mutation and updated after commit or rollback. If Wings exits mid-transaction, the next startup blocks new mutations. If the desired contract was persisted, startup completes the journal only after every configured driver independently verifies the live desired state; otherwise the authenticated verify-recovery endpoint must confirm that every driver has returned to the previous contract. Verification is read-only by default; an operator may explicitly request an nftables repair with `?repair=true`, after which the endpoint performs the same verification. Divergent state remains blocked for manual repair.

The existing allocation firewall remains a separate reconciler and owns its `FEATHER-ALLOC` chains under Docker's `DOCKER-USER` chain when iptables is available. The Network Manager additionally registers dedicated drivers for virtual links/addresses, policy routes, explicit IP forwarding, nftables firewall/DNAT/SNAT, Docker networks, and FeatherProxy topology. It does not modify UFW, firewalld, Docker-owned tables, physical interfaces, global routing tables, or tunnel configuration. UFW/firewalld are detected but remain independently authoritative; a rule accepted by the Network Manager table can still be dropped by another base chain.

## API

All Network Manager routes below are registered in the node-authenticated API group.

- `GET /api/network/manager/status` returns host inventory, protected listeners, the current contract, allocation conflicts, FeatherProxy state, allocation-firewall state, failover status, and a read-only health result for every registered driver.
- `GET /api/network/manager/interfaces`, `/routes`, `/rules`, `/listeners`, `/docker`, and `/firewall` expose the corresponding read-only host inventories.
- `GET /api/network/manager/contract` returns the persisted desired contract.
- `POST /api/network/manager/plan` validates a complete desired contract and returns a driver-by-driver plan without mutation.
- `POST /api/network/manager/apply` applies the desired contract through the transaction coordinator. The JSON body contains `contract` and an optional `approve_removals` array.
- `GET /api/network/manager/failover` returns current primary/backup health and active route state.
- `GET /api/network/manager/transactions` and `GET /api/network/manager/transactions/:id` expose durable transaction history.
- `POST /api/network/manager/transactions/:id/rollback` restores the previous contract only when the current contract still matches the transaction's committed desired state.
- `POST /api/network/manager/transactions/:id/verify-recovery` clears an interrupted-transaction block only after every configured driver verifies that live host state matches the previous contract. It is read-only and does not attempt to repair a divergent host automatically.
- `POST /api/network/manager/reconcile?dry_run=1` previews the existing allocation-firewall reconciliation; without `dry_run=1`, it applies that separate reconciliation.
- `PUT /api/featherproxy/topology` remains the Panel-facing topology endpoint, validated and applied transactionally by the Network Manager.
  The endpoint returns 409 when the submitted revision is older and the live topology already contains the same topology contents (the update is superseded and already applied). It returns 412 when the submitted revision is older but its contents differ from live state; the request must be rebased and is not treated as successful. It returns 422 for topology/port conflicts, 400 for malformed topology, and 502 for agent or rollback failures.

All endpoints are protected by the Wings node authorization middleware.

## Contract persistence

The endpoint contract is stored in `system.root_directory/network-contract.json`, written through a temporary file and atomic rename with mode `0600`. The file is schema-versioned and rejects symlinks, unknown fields, oversized content, trailing data, and invalid contracts. Public endpoint identities (including DNS hostnames) remain protected metadata. Managed DNS records are separate explicit resources and are reconciled through the configured DNS provider. Record owner names must be lowercase and omit the trailing dot; TXT owner labels may begin with an underscore (for example `_acme-challenge.example.com`), while CNAME targets must be hostnames. Each Wings installation persists a unique node identity and stores it in Cloudflare ownership comments, preventing nodes sharing a zone from claiming one another's records. Legacy comments from before node-scoped ownership are treated as unowned and must be recreated under the new identity before they can be managed; back up `network-manager-node-id` with the Wings root directory.

Topology removals require explicit approval through HTTP query parameters, separate from the topology body. Repeat `approve_removal` once for each approved identity. For example:

```http
PUT /api/featherproxy/topology?approve_removal=featherproxy%3Aproxy%3Aproxy-id
```

For multiple removals, include multiple `approve_removal` parameters. Use these stable approval keys:
- `featherproxy:peer:<node-id>` to remove a peer.
- `featherproxy:network:<network-id>` to remove a network and its members.
- `featherproxy:member:<network-id>:<server-uuid>` to remove one member while retaining its network.
- `featherproxy:proxy:<proxy-id>` to remove a public proxy listener.

Omitting an entry from the desired topology never counts as approval. Approvals are evaluated independently for each removed identity.


## Health checks and path failover

A failover group references two pre-authorized routes with the same destination and routing table, but distinct next hops, distinct network interfaces, and metrics. The preferred and standby metrics are explicit. The preferred metric must be lower than the standby metric. FeatherWings probes each path independently using ICMP bound to its interface and a temporary fwmark policy rule selecting the group's managed routing table, evaluates packet loss and average latency, and requires configurable consecutive failure/recovery thresholds before switching. The active path and route metrics are committed through the normal Network Manager transaction, so the state survives restarts and appears in node status and `GET /api/network/manager/failover`.

Failover is limited to the two routes declared in the group and their dedicated routing table. It never creates a new route or alters the host's global default route. The node requires the `ping` utility and permission to send ICMP. ICMP filtering, asymmetric routing, and the choice of probe target can affect results; this mechanism does not replace application-level health checks.


Managed links that are still referenced by managed routes must be drained in two transactions: first remove or move those routes, then remove or recreate the link. This avoids link teardown racing the route driver within one multi-driver transaction.


### IP forwarding policy

IP forwarding is global host state and is never enabled implicitly. To allow IPv4 DNAT, set `managed_forwarding.ipv4: true`; for IPv6 DNAT, set `managed_forwarding.ipv6: true`. Each family is optional, and `false` explicitly disables that sysctl. The forwarding driver captures the pre-transaction value, verifies it again before writing, and can restore it during rollback. The driver writes the live kernel sysctl and maintains the owned `/etc/sysctl.d/90-featherwings-network-manager.conf` drop-in so the requested values survive reboot. The drop-in is written atomically, is limited to the two forwarding keys, and is only replaced or removed when its contents match the previous managed contract. An existing unowned file or unexpected drift causes the transaction to fail closed. Removing the policy removes only this owned drop-in and intentionally leaves the current runtime kernel setting unchanged.

### Outbound SNAT and masquerade

Declare `managed_snat_rules` for traffic leaving private networks. Use `to_address` for fixed SNAT or omit it for masquerade; an output interface is mandatory. Every rule must specify a source or destination CIDR so translation cannot accidentally affect all host traffic. IPv4/IPv6 forwarding must already be enabled or explicitly set in `managed_forwarding`.

### Managed DNS records

Cloudflare is the first supported DNS provider. Configure it under `system.network_manager.dns`; keep the token in an environment variable or a root-readable `file://` secret rather than a literal in the YAML file:

```yaml
system:
  network_manager:
    dns:
      provider: cloudflare
      zone_id: YOUR_CLOUDFLARE_ZONE_ID
      api_token: "$CLOUDFLARE_API_TOKEN"
```

The contract can declare `managed_dns_records` with stable IDs, lowercase fully-qualified names **without a trailing dot**, record types `A`, `AAAA`, `CNAME`, or `TXT`, content, TTL (`1` for automatic or `60`–`86400` seconds), and optional Cloudflare proxying for A/AAAA/CNAME records. TXT owner labels may begin with an underscore (for example `_acme-challenge.example.com`); CNAME targets must remain hostnames. Example:

```json
{
  "managed_dns_records": [
    {
      "id": "panel-web",
      "name": "panel.example.com",
      "type": "A",
      "content": "203.0.113.10",
      "ttl": 300,
      "proxied": true
    }
  ]
}
```

Every managed record is tagged with a provider comment containing its Network Manager ID. The driver never adopts or deletes an unowned record, rejects unexpected duplicates and drift, rechecks provider state before mutation, and includes create/update/delete operations in transaction rollback. Changing or removing an existing record requires explicit approval (`dns:<id>`). The Cloudflare token needs DNS edit permission for the configured zone. No DNS records are changed unless they are explicitly declared in the contract. Cloudflare ownership comments are scoped to a persistent per-Wings node identity; legacy comments created before node scoping are intentionally treated as unowned and must be recreated under the new identity before this node can manage them.