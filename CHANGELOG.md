## Unreleased

### Added

- Private networks through FeatherProxy by @nayskutzu, off by default (`featherproxy.enabled`):
  - When a server container is created (on install and on every start), Wings asks the local FeatherProxy agent for the server's private networks. It adds the agent's `FEATHERPROXY_*` variables (`FEATHERPROXY_IP`, `FEATHERPROXY_HOSTNAME`, `FEATHERPROXY_NETWORK`, `FEATHERPROXY_DNS` and one `FEATHERPROXY_IP_<NETWORK>` per network) and puts the internal resolver first in the container's DNS, then has the agent attach the container with its fixed address before it starts. Servers without networks are created as before.
  - Deleting a server asks the agent to detach its container.
  - `/api/featherproxy/*` lets the Panel reach the agent through Wings with the node token: `GET system`, `topology`, `peers`, `networks`, `proxies` and `servers/:uuid`, `PUT topology`, `POST servers/:uuid/attach` and `DELETE servers/:uuid`. Anything else answers 404; a disabled integration answers 503 and an agent that does not answer 502.
  - The agent's token is read from its configuration (`featherproxy.config_file`, default `/etc/featherproxy/config.yml`) unless `featherproxy.token` is set. When the agent cannot be reached the server starts without its private networks, or fails to start with `featherproxy.required: true`.
  - `/api/system` lists `private_networks` while the integration is on and the agent answers (checked at most every 30 seconds).
- Per-server crash policy (`crash_policy`: auto restart, maximum restarts, window and cooldown) with exit code and out of memory flag in crash state reports, per-user hidden file patterns (`ignored_files` in tokens, SFTP and `ws/permissions`) applied to listings, reads, writes and archives, and host device passthrough (`devices`) mapped to Docker devices; `/api/system` lists `crash_policy`, `user_ignored_files` and `device_passthrough`. by @nayskutzu
- `restic` and `kopia` backup adapters (`system.backups.restic`, `system.backups.kopia`) with incremental snapshots, ignore and denylist handling, restore, delete and download, reported as `backup_restic`/`backup_kopia` in `/api/system`; and a daemon schedule engine (`/api/servers/:server/schedules`, `daemon_schedules`) with cron, conditions, branching, console and state waits and file steps by @nayskutzu.
- Daemon capabilities matching Calagopus Wings by @nayskutzu:
  - `/api/system` lists every capability this node supports in `features`, adding `file_op_progress`, `file_history`, `file_collaboration`, `trash`, `backup_abort`, `install_abort`, `directory_download`, `files_patch`, `sqlite_query`, `largest_directories`, `file_lines`, `file_stat`, `create_symlink`, `aggregate_ws`, `system_logs` and `ws_live_permissions`. Existing flags and the response shape are unchanged.
  - `POST /api/servers/:server/backup/:backup/abort` (also `DELETE`) stops a backup while it is being created, removes the partial archive and reports the backup as failed to the panel; the websocket completion event carries `is_aborted`. `POST /api/servers/:server/install/abort` stops a running installation, removes the installer container and reports the install as unsuccessful. Both answer 409 when nothing is running.
  - `GET /download/directory?token=...&archive_format=tar_gz|tar|zip` streams a directory with a regular file download token, without buffering the archive. Symlinks are stored as links, special files are skipped and denylisted entries are left out.
  - New file endpoints under `/api/servers/:server/files`: `POST /patch` applies a unified (git style) diff from inline data or a file, checking every file before writing any; `POST /sqlite-query` runs a read-only query on an SQLite database in the server, opened through the contained file descriptor; `GET /largest-directories` lists the directories whose own files use the most space; `GET /lines` reads a line range from a file; `POST /stat` returns metadata for several paths; `POST /create-symlink` creates a symlink whose link and target stay inside the server root and outside the denylist, including anything inside a target directory. Snake case aliases (`/sqlite_query`, `/largest_directories`, `/create_symlink`) are accepted too. All of them go through the contained server filesystem and the egg denylist.
  - Node level websockets authorized with the node token: `/api/servers/utilization/ws` (resource usage of every server), `/api/system/stats/ws` (node utilization) and `/api/system/logs/:file/ws` (a file in the log directory, starting with its last `lines` lines and following new output), plus `GET /api/system/logs` to list the log files. They stop as soon as the client disconnects.
  - `POST /api/servers/:server/ws/permissions` replaces the permissions of a user's open websocket connections without reconnecting, and disconnects users that lose `websocket.connect`; a token issued afterwards uses its own permissions again. `POST /api/permissions/invalidate` drops pushed permissions and reconnects the affected users (`users`, or every user on the `servers` selected), and `revoke_users` works like `/api/deauthorize-user` on every server.
- Firewall rules derived from allocations by @nayskutzu, off by default (`system.allocation_firewall.enabled`, `backend: auto`):
  - Every port allocated to a server on the node is accepted for TCP and UDP in the `FEATHER-ALLOC` (IPv4) and `FEATHER-ALLOC6` (IPv6, through ip6tables) chains, reached by one tagged jump from Docker's `DOCKER-USER` chain. The jump goes before the first DROP, REJECT or RETURN there. Rules match the published address and port with conntrack (`--ctstate DNAT --ctorigdst --ctorigdstport`), consecutive ports are merged into ranges, and loopback and Docker interface allocations are skipped.
  - The rules only accept traffic: nothing is dropped or rejected and no chain policy changes. They matter on hosts that filter published container ports in `DOCKER-USER`; without such a filter Docker already lets published ports through.
  - The chains are rewritten in one `iptables-restore --noflush` call that only touches our chain. Wings reconciles on boot, when a server is created, deleted, synced or transferred, when the configuration is updated, and every 60 seconds to repair changes made outside Wings. Running it again without changes does nothing.
  - Turning the setting off, or choosing a backend this version cannot use (`nftables`, `ufw`, `firewalld` are reserved), removes the jumps and chains. Families with rules are remembered in `allocation-firewall.json` in the root directory, so a node that never used the feature runs no firewall command.
  - `GET /api/firewall/allocations` shows the backend, active firewall managers (ufw, firewalld), and per family whether the chain and jump exist and match. `POST /api/firewall/allocations/reconcile` applies the rules, or with `dry_run=1` returns the planned changes. `/api/system` lists the `allocation_firewall` feature.
- Support for creating servers from backups by @nayskutzu:
  - Restores accept `source_server`, the UUID of the server the backup was made of, so a local or PBS backup of another server on this node, including one kept after its server was deleted, can be restored onto a new server. It must be a UUID because it is part of the backup path. Without it the backup is looked up under the restored server, as before.
  - `DELETE /api/servers/:server?keep_backups=1` leaves the server's local and PBS backups in place, even when `remove_backups_on_server_delete` is on, and answers with the `X-FeatherWings-Backups-Kept: 1` header.
  - New route `DELETE /api/backups/:server/:backup` deletes a kept backup of a server that no longer exists on the node. It answers 404 when the backup is not there and 409 when the server still exists.
  - `/download/backup` serves kept backups when the panel marks the token as `kept`; the server UUID in the token has to be a canonical UUID.
  - The restore status sent to the panel includes the UUID of the restored server, and `/api/system` lists the `backup_restore_from_source` and `keep_backups_on_delete` features.

### Fixed

- Creating an archive of a server's files could include files from the host. The files were opened by their path on the host, so a server that replaced one with a symlink at the right moment got the file it pointed to. They are now only opened through the server's filesystem, which does not follow such a link. The progress of a compression no longer uses the size of a file outside of the server either. All versions since v1.0.3 are affected. By @nayskutzu.
- CI, nightly, release and Docker builds use Go 1.27.5, and tests run on Go 1.26.12 and 1.27.5. With `golang.org/x/net` 0.64.0 this fixes 6 known vulnerabilities in HTTP/2, multipart and JSON handling (GO-2026-7037, 7038, 7039, 7049, 7051 and 7052). `golang.org/x/image` and `lego` are updated too by @nayskutzu.
- Backups, transfers and archives that could not be written completely are reported as failed by @nayskutzu (ported from pterodactyl/wings `c792d37` and pelican-dev/wings#272). An error while writing the last part, such as a full disk, was ignored before, which left a cut off archive that counted as successful. A failed local backup is deleted, and a file that is deleted or gets shorter just before it is added no longer makes the whole backup fail.
- Compressing a file inside of a subfolder of the current folder works. It was looked up directly in the current folder before.
- Port the hardening from pterodactyl/wings (`994e2df`, `385efe6`, `7a2ad84`, `aad3746`, `56a7758`, `c792d37`) by @nayskutzu:
  - At most 10,000 activity events are kept per server while they wait to be sent to the Panel. When the node has more than 100,000, they are deleted from the servers with the most events, so one busy server no longer pushes out those of the others. Repeated SFTP writes to a file in the same minute are stored once.
  - The console throttle counts every started KiB of a line as a line, so very long lines no longer get around it.
  - Uploads stop when the user's access is revoked, or the server is suspended, deleted, installing, restoring or transferring, and when no data arrives for 5 minutes. Before, this was only checked before the upload started, and suspended servers accepted uploads.
  - Requests to the authenticated API are limited to 16 MiB, except for writing a file. Renaming, deleting, compressing, changing permissions and uploading is limited to 10,000 files per request, with 8 files handled at a time, and a request can send at most 1,000 console commands. Websocket messages over 64 KiB are no longer read into memory, and neither are Panel responses over 64 MiB.
  - Directories nested more than 256 levels deep are no longer read, since every level uses a file descriptor. Backups and archives that include them fail, and a server with a disk limit counts as over it until they are deleted. Paths longer than 4096 bytes are refused.
  - An SFTP session can have at most 16 directory listings open, and usernames over 256 characters are refused.
  - Revoked tokens are forgotten after 7 days instead of being kept until Wings restarts.
- Port fixes from pelican-dev/wings (#273, #274, #284, #285) and pterodactyl/wings (`c016a30`, `c792d37`, `385efe6`) by @nayskutzu:
  - Decompressing a single gzip (or similar) file whose name does not end in the lowercase suffix of its format, such as `level.dat` or `LOG.GZ`, no longer destroys it. The suffix is matched in any case, and a file without one is written to `<name>.decompressed`.
  - Revoking a user's access closes their SFTP connections. Before, only the open sessions ended and the client could open a new one, or a console, on the same connection with its old permissions. Access revoked while the user is logging in is refused too, and a connection can have at most 10 channels open.
  - A transfer that fails while the source node is reading files, backups or logs ends with that error instead of hanging, and stops reading files before it returns. With `perform_checksum_checks` on, the target node includes the last bytes of the archive in the checksum, which could be left out and refuse a valid archive.
  - A backup is reported as failed when the Panel could not be told about it, since it is deleted in that case. An S3 part uploaded without an ETag in the answer fails the backup.
  - `config.yml` is replaced in one step, so a crash or full disk while saving cannot leave it cut off. Its mode, owner and symlinks are kept, and a file that is bind-mounted on its own is still written in place.
  - Timezones with digits, hyphens or a plus sign, such as `America/Port-au-Prince` and `EST5EDT`, are accepted. `.properties` values that end in a quote stay intact, and a first line longer than 64 KiB no longer fails.
  - The local database uses a write-ahead log and `synchronous = NORMAL`, so a power loss cannot corrupt it. This adds `wings.db-wal` and `wings.db-shm` beside `wings.db`.
  - A console line that marks a server as started no longer overwrites a stop that happens at the same moment, a server that has to be killed is killed when the stop request was canceled, a failure to create the Docker client is returned every time, and the installer container is removed when its server is deleted during the install. Disk usage keeps its last value when the quota lookup fails instead of showing -1.
- Disk usage was only measured once after Wings started, so servers that wrote files themselves showed far too little usage and were not held to their disk limit. It is measured again every `disk_check_interval` (150 seconds by default) by @nayskutzu.
- Directory renames and SFTP deletes follow the file denylist by @nayskutzu (ported from pelican-dev/wings#268, with extra checks for the trash):
  - Renaming a directory over HTTP or SFTP checks every entry inside it, where it is now and where it would end up, so a denylisted file can no longer be moved out of its protected path, and a file can no longer be put on a protected path by renaming its parent. Renames made by users are serialized, the moved tree is checked once more after the rename, and a rename that turns out to hold a denylisted file is undone (beside the source as `<name>.restored-<random>` if something was created there in the meantime). On Linux, where the kernel and filesystem support `renameat2` with `RENAME_NOREPLACE`, renaming onto a name that was taken after the check is refused by the kernel instead of replacing it; elsewhere the check made just before the rename is all that stops it.
  - SFTP RMDIR, and REMOVE sent for a directory, leave denylisted files in place like the HTTP delete endpoint and answer "permission denied" when something was left behind.
  - Moving a folder to the trash is refused when a denylisted file is inside it, also when one is written into it while it is moved. A denylist entry for a folder (`name/`) applies to the folder itself, also when it is empty.
  - Creating a folder and changing permissions over HTTP are refused for denylisted paths (ported from pterodactyl/wings v1.13.6).
- Router and Panel client fixes ported from pelican-dev/wings#271 by @nayskutzu:
  - Tokens that are not valid yet (`nbf`) are refused and reported as a JWT error on websockets; an upload token without a unique ID is refused; the websocket denylist check takes the payload lock; the websocket limiter creates one limiter per shared event bucket and tracks throttling per bucket.
  - A remote download cancelled before it starts no longer runs, the cancel function is guarded by a lock, and a server with no downloads left is dropped from the download cache. A pull refused by the denylist is cancelled instead of staying tracked.
  - The file search stops when the client disconnects and answers with one JSON document; a timeout or a cancelled request is answered with the intended 504 or 400; a Panel error without a response has status code 0 instead of panicking; custom Panel headers can no longer replace `Authorization`, `User-Agent`, `Accept` or `Content-Type` whatever their capitalisation.
- The "configuration file not found" notice prints the default location from the configuration (pelican-dev/wings#265). `make rmdebug` starts dlv on 127.0.0.1 only. Docker images are cross-compiled on the build host instead of under QEMU and tag builds reuse the layers cached by main (pelican-dev/wings#263), CodeQL uses the v4 actions without persisted checkout credentials, the Push workflow only has read access and the release workflow validates the tag format before using it (pelican-dev/wings#275). by @nayskutzu
- Server firewall rules are no longer added again on every sync or Wings restart by @nayskutzu: the check for an existing rule looked at `filter/DOCKER-USER` while rules are inserted into `raw/PREROUTING`, so it never found them. Insert, check and delete now build the same rule from one place.
- Console output no longer stalls when a websocket client drains its buffer at the same moment an older message is dropped from a full buffer. Dropping the oldest message now never waits, so later console lines and disconnecting clients are not held up. by @nayskutzu

- Harden the MOTD listener, archive browsing, file imports and websocket permission checks by @nayskutzu:
  - The Java MOTD listener of the AlwaysMOTD module refuses packets with an invalid or oversized length instead of stopping Wings, closes connections that stay idle for 10 seconds or stay open longer than 30 seconds (plus the configured response delays), and handles at most 128 connections per port at once.
  - Browsing a ZIP archive or extracting selected entries from it indexes folders shared by many entries only once, and refuses archives whose entry names are longer than 4096 bytes or too deeply nested to index, with the same 400 answer as an archive that cannot be browsed.
  - SFTP and FTP imports write through the server filesystem: names sent by the remote server must be a single path element, paths that go through a symlink outside the server folder are refused, imported files count against the disk limit, skip files on the denylist and are owned by the server user. Wiping the destination before an import removes only what is inside the server folder.
  - Command suggestions and collaborative editing events check the permissions of the token validated for that message.
  - The built-in FastDL HTTP server has header read and idle timeouts.
  - `Proc()` returns the resource usage values without copying their lock.
- MOTD listener, import and collaborative editing follow-up by @nayskutzu:
  - The Java MOTD listener sends one status response per connection and also ends the connection at the end of its lifetime while waiting to answer. Writes and the configured delays are limited to that lifetime.
  - Imports skip files on the denylist before they are read from the remote server. An error while inspecting a remote symlink stops the import instead of leaving the file out; a symlink that points nowhere is still skipped.
  - The activity for a collaborative editing save names the user of the token that authorized the save.
- A PBS backup picked by its snapshot path must match the requested backup by @nayskutzu: when the snapshot has panel notes for a different backup, the lookup answers 404 instead of using it, so deleting or restoring backup X with the snapshot of backup Y of the same server no longer touches Y. Snapshots without notes (older backups) are still found by their path; when the notes cannot be read, the lookup fails instead of guessing.

## v1.5.3

### Changed

- Update module versions used by Wings, including compress, brotli, websocket, quic-go, go-jose, OpenTelemetry, pkg/sftp and golang.org/x. by @nayskutzu

### Fixed

- File listing, archive, token and log handling follow-up: transfer tokens issued in the same second as a Wings restart are still accepted, archives skip denylisted files when a selected folder path ends with a slash, and the request error log test restores the original logger. by @nayskutzu
- Tighten file listing, archive, token and log handling: directory listings and SFTP listings no longer show names from the file denylist, archives skip those files inside selected folders and refuse LZIP input, properties files are updated without expanding `${}` references, one-time upload tokens are remembered until they expire, transfer tokens issued before a Wings restart are refused, and request error logs record the path without the query string. by @nayskutzu
- Server lifecycle and diagnostics hardening by @nayskutzu:
  - Installs, backup restores and transfers of a server can no longer run at the same time. A restore, install or reinstall requested while one of them is in progress is answered with 409, and an install that loses the race is reported to the panel as unsuccessful without touching the running operation.
  - The installation log no longer contains the values of password, token, key, license and similar egg variables. They are shown as `********`, also where they appear inside `STARTUP`.
  - Diagnostics reports (`wings diagnostics` and `/api/system/diagnostics`) remove the node token, the metrics token, JWTs and `token` query parameters from the whole report, including the included `wings.log` lines, and endpoints are removed from the logs as well when they are not included. Uploads time out after 30 seconds and read at most 64 KiB of the paste service's answer.
  - Syncing a server's configuration from the panel replaces only its values and keeps the lock that guards them, so requests waiting on the configuration during a sync can no longer stay blocked.
  - Checksums sent with an incoming transfer are read up to 128 bytes; a larger one is refused with 400.
  - When the console stream of a running container ends, Wings retries a failed inspect before deciding anything, attaches again up to 3 times in 5 minutes, and terminates the container if its state cannot be read or it cannot be attached to, instead of marking the server offline while the container may still be running.
- SFTP uploads no longer truncate an existing file unless the client asks for it, so resuming an interrupted upload keeps what was already uploaded instead of filling it with zero bytes (pelican-dev/wings#238). An exclusive create of a file that already exists is refused. Setstat now applies the access and modification times the client sends and only changes the permissions when the client sends them, so preserving timestamps no longer resets files to `0644` (pelican-dev/wings#240) by @nayskutzu.
- With `system.quotas.enabled`, servers can start, restart and reinstall again instead of failing the Panel sync with `quotactl: no such process`. The quota library reads the project quota back as a user quota; that read-back error is now checked by reading the quota as a project quota (pelican-dev/wings#239) by @nayskutzu.
- With `system.quotas.enabled`, a server whose data folder was removed can be reinstalled again. The folder is made again and its quota project set on it before the quota is applied, instead of the reinstall failing with `lstat ...: no such file or directory` before it gets to make the folder (pelican-dev/wings#244) by @nayskutzu.
- Folders of a transferred server keep the mode they had on the source node, so a read-only folder (for example `0555`) no longer arrives as `0755`. Modes are applied after the last file is written, deepest folder first (pelican-dev/wings#241) by @nayskutzu.
- On cgroup v2 hosts Wings no longer sends `OomKillDisable` when creating or updating containers. cgroup v2 has no such setting, so Docker ignored it and logged a warning each time; on cgroup v1 the egg's OOM killer setting is applied as before by @nayskutzu.
- Restoring a backup without deleting the server's files first now replaces a file or symlink that is in the way of a symlink from the backup, instead of silently keeping the old entry. A folder in the way is kept by @nayskutzu.
- TOML configuration files are written with the same size and disk space checks as the other formats, so a result that is too large or doesn't fit in the server's disk space leaves the file as it was instead of truncating it by @nayskutzu.
- When the console stream of a running container ends, Wings now waits for Docker with a backoff (up to 10 minutes) instead of terminating the container when Docker doesn't answer, for example while dockerd restarts with live-restore. The container is only terminated when Docker confirms it is running and attaching to it failed 3 times within 5 minutes; a stream that keeps getting lost but can be attached to again only slows down re-attaching. If Docker still doesn't answer, the server is marked offline without counting as a crash and the runtime reconciliation attaches to it again once Docker reports it running by @nayskutzu.
- Resource polling (CPU, memory, disk) keeps running when the console attach stream is replaced while the container is still running. A polling request made by the new attach session while the previous session's loop is still shutting down is kept and taken over when that loop exits, instead of being dropped, so usage no longer stays at 0 when runtime reconciliation is disabled. Follow-up to #44. by @nayskutzu
- A server's state is no longer changed by its console output: a line that equals the egg's stop command does not put a running server into the stopping state. The stopping state is set when the stop command is actually sent (the egg's stop command is now known from start-up, so this also works for servers that were re-attached after a restart of Wings), so crash detection and feature detection keep working. by @nayskutzu

## v1.5.2

### Added

- Health checks and Prometheus metrics. `/health/live` and `/health/ready` return JSON with a result for each check (Docker, data directory writable, free disk space, SFTP listener, Panel reachability), answering 200 or 503; check messages are only shown to authenticated callers. An optional `/metrics` endpoint (off by default, `metrics:` in config.yml) exports Go and process metrics, API request counts and latency, per-server state, CPU, memory, disk, network and uptime by server UUID, servers by state, backups and transfers in progress and failed, SFTP sessions, websocket connections, Docker reachability and Panel contact. It can use its own listener, and is never served on a public address without a bearer token or an IP allowlist. Example Prometheus scrape config, alert rules and a Grafana dashboard are in `contrib/`, see `docs/observability.md`. by @nayskutzu

### Fixed

- Egg YAML config updates no longer change the type of a value shared through a YAML alias: changing an anchored `1` to `1.0` leaves the alias copy as `1`, and whole floats such as `1.0` stay floats in newly added keys. When a replaced value is shared through an alias, the alias is written as a plain copy of the old value. CI, nightly, release and Docker builds use Go 1.27.4, and tests run on Go 1.26.11 and 1.27.4. by @nayskutzu
- Ported download and YAML config fixes from pelican/wings by @nayskutzu:
  - Backup and file download links can be used again until they expire instead of only once, so browsers (Chromium download protection), antivirus software, download managers and reconnects no longer get a 404 near the end of large downloads. Downloads support `Range`, `If-Range` and `HEAD`, so they can be resumed. Upload links stay single-use. Ported from pelican/wings#231.
  - Egg YAML config files keep their comments, blank lines, key order, indentation and quoting when values are replaced, and are not rewritten at all when nothing changed. Merge keys are written as plain `<<` (no `!!merge` tag), which js-yaml can read. Ported from pelican/wings#234 and the YAML part of pelican/wings#247.
- Generated nginx server proxy configs forward WebSocket upgrades (`proxy_http_version 1.1`, `Upgrade` and `Connection` headers) and send `X-Forwarded-Proto`, so WebSocket connections work behind the proxy. (#37) by @Crackhead-gsk
- Container, install and image pull fixes, partly ported from pelican/wings (#41) by @nayskutzu:
  - `/etc/passwd` is mounted read-only into server containers again when `system.user.mount_passwd` is enabled (default), and a matching `/etc/group` is now generated and mounted too (`system.user.group_file`, default `/etc/featherpanel/group`), so images that look up the container user no longer show "I have no name!". The files are written after the system user is resolved, so they carry the right UID and GID (the container UID and GID in rootless mode), and a custom server mount on `/etc/passwd` or `/etc/group` takes precedence over the generated file.
  - If the installer container is removed before its output is read (for example by a container prune), the installation log is skipped instead of crashing Wings. A panic during an installation is now reported to the panel as a failed install and no longer stops the daemon. Ported from pelican/wings#254.
  - Image pulls check the Docker pull stream for errors, so a pull that fails part way (missing manifest, registry rate limit) is reported instead of looking successful, and an existing local image is used as a fallback like for other pull errors. The local image is now looked up by reference, so `alpine:latest` also matches `docker.io/library/alpine:latest`. This also applies to installer images. Pull progress in the console shows a progress bar with percentage and sizes. Ported from pelican/wings#248.
  - One invalid `replace` entry in an egg config file no longer disables all of that file's replacements; only the invalid entries are skipped and logged. Ported from pelican/wings#254.
  - With ISPN enabled, a port whose only allocations are on 127.0.0.1 is no longer passed to Docker with an empty binding list, which recent Docker Engine versions publish on every interface at a random host port. Same fix as pelican/wings#253.

## v1.5.1

### Security

- A failed incoming transfer on a shared storage pool no longer deletes the server's data folder, which is the source node's live data. Transfers are refused when the server's files already exist on a non-pooled node, only one transfer per server is accepted at a time, and a failed transfer also removes its quota, received backups, install log and machine-id file. Ported from pelican/wings#247. by @nayskutzu
- Backups received in a transfer are written as 0600 in a 0700 folder, like locally created backups (were 0644 in 0755), and only moved into place after the transfer is verified. Ported from pelican/wings#247. by @nayskutzu
- SFTP rename and symlink check the target path against the egg's file denylist, not only the source. Ported from pelican/wings#210. by @nayskutzu
- The CPU burst cgroup path must belong to the container, so a reused PID cannot get the burst written into an unrelated cgroup. A disabled burst is cleared on reattach, and the CPU quota is at least 1ms. Ported from pelican/wings#210. by @nayskutzu

### Fixed

- A kill sent while a server is still booting waits up to 30 seconds for the boot to finish instead of being lost or leaving a running server shown as offline. Ported from pelican/wings#233. by @nayskutzu
- Docker log drivers other than `local` (fluentd, loki, syslog, ...) no longer get the `local` driver's default options merged in, which made Docker refuse to create the container with "unknown log opt". Ported from pelican/wings#229. by @nayskutzu
- Invalid, badly signed or expired tokens on downloads, uploads and transfers return 401 instead of 500 and are no longer logged as server errors. Ported from pelican/wings#247. by @nayskutzu
- Local backups stored in the flat layout used by Pterodactyl Wings (`<backup_dir>/<backup>.tar.gz`) are moved into the server's backup folder when they are downloaded, restored, deleted or transferred, so they no longer 404 in the panel and stay on disk. Wings warns on startup if any are left. Ported from pelican/wings#232. by @nayskutzu
- Configuration updates from the panel are applied one at a time, so overlapping updates cannot leave Wings and its panel client on different tokens. Ported from pelican/wings#210. by @nayskutzu

## v1.5.0

### Added

- Dropbox backups send the archive's Dropbox `content_hash` with the completion report, so the panel can verify the stored file by hash and not only by size. Needs FeatherPanel v1.5.3. (#32) by @nayskutzu

### Fixed

- Servers restored when Wings boots only auto start when the panel's auto start setting allows it. Needs FeatherPanel v1.5.3. (#19) by @nayskutzu
- Turning off crash detection for a server applies live; Wings reads the current setting instead of a per server copy, so no Wings restart is needed. Needs FeatherPanel v1.5.3. (#20) by @nayskutzu
- After a successful incoming transfer the transferring flag is cleared before the panel is told, so the panel can start the server again (FeatherPanel transfer power restore, #368). (#25) by @nayskutzu
- Filesystem errors keep their not-found error code instead of turning into a generic error. (#17)
- Environment variables that are `null` in the panel return an empty string instead of logging a warning, and `int32` values no longer panic. (#18)
- Ported security and bug fixes from pterodactyl/wings and pelican/wings: malformed SFTP Setstat requests no longer crash the node (GHSA-p682-235x-522p), `wings.log` is written through the logrotate wrapper, deauthorizing a user revokes their tokens on every server and only closes their own websockets, and CORS preflights send `Access-Control-Allow-Private-Network`. (#21) by @nayskutzu
- Security hardening from upstream (#22) by @nayskutzu:
  - Connection limits for SFTP and websockets, open file limits for SFTP, and HTTP timeouts.
  - A disk space reserve, a remote download allowlist, and stricter validation of mounts, UUIDs and commands.
  - Symlink and hard link containment, safer uploads and downloads, and parser hardening.
  - The panel can now only change the panel-managed settings (debug, uuid, tokens, API and SFTP port) through `POST /api/update`, and new tokens apply without a restart.
- macOS builds no longer fail on `O_PATH`, and tests that only work on Linux are skipped there. (#22) by @nayskutzu

### Added

- CPU burst: servers with a CPU limit can bank unused CFS quota and spend it on short spikes without raising their long term limit (`docker.cpu_burst.enabled`, default on, and `docker.cpu_burst.percent`, default 100). Needs Linux 5.14+ and a writable cgroup hierarchy, otherwise it is skipped with one warning. `docker.cpu_period` (default 100000µs) makes the CFS period configurable; quotas scale with it so CPU limits stay the same. Reported to the panel as the `cpu_burst` feature. Ported from pterodactyl/wings@2cc8a10. by @nayskutzu

- `resumable` backup adapter for bring-your-own storage (Google Drive, OneDrive, Dropbox). The panel opens the upload session and Wings uploads in chunks with retries, `Retry-After` support and resume after failures, without getting long-lived provider credentials (it only gets the session URL and, for Dropbox, a short-lived access token). Restores accept optional `headers` and resume dropped downloads with `Range` requests. `/api/system` now returns `features.resumable_backup_upload`. See `docs/resumable-backups.md`. by @nayskutzu
- Chunked, resumable file uploads (`/upload/chunk`), so uploads work behind Cloudflare's 100 MB request limit and continue after a reload or network drop. See `docs/chunked-uploads.md`. Needs FeatherPanel v1.5.3 or newer. by @nayskutzu
- `system.check_install_exit_code`: mark an install as failed when the install script exits with a non-zero code. It is off by default, and then only a warning is logged. (#23) by @nayskutzu
- `docker.cpu_shares`: CPU weight for containers that have a CPU limit. The default stays 1024; set it to 0 to use the Docker default. (#23) by @nayskutzu
- S3 backups upload parts concurrently when the panel sends `max_concurrent_uploads`; otherwise they upload one at a time, as before. (#23) by @nayskutzu
- The compose example mounts `/run/wings`, where the machine-id files are written. (#23) by @nayskutzu
- `system.check_install_exit_code` and `docker.cpu_shares` can be set per node from FeatherPanel v1.5.3 (Admin, Nodes, Advanced, #363). (#23)

## v1.4.1

### Fixed

- PBS snapshot list/delete no longer passes `--backup-type`/`--backup-id` to `proxmox-backup-client snapshot list` (use group `ct/<server-uuid>` instead), fixing parameter verification failures on current client versions. by @nayskutzu
- Fixed: listing archive (zip) contents no longer fails with "duplicate entries in zip file" errors if multiple files share the same path. by @nayskutzu


## v1.4.0

### Fixed

- PBS `fingerprint` is not required: leave it empty for Let's Encrypt/ACME (trusted CA); when unset, inherited `PBS_FINGERPRINT` is cleared so renewals are not pinned to a stale cert. by @nayskutzu
- Handle SSH channels concurrently to fix 40s freeze by `@xgabi86`(pelican/upstream)
- Server `restart` now force-destroys the container before start so synced launch parameters take effect (previously `Start` could attach to a still-running instance and leave the old command line).
- Resource stats no longer stick at `0` after Wings re-attaches to an already-running container (e.g. `systemctl restart featherwings` on Docker 29): the Docker stats stream is retried while the process stays active, and runtime reconcile now sets `running` before Attach so polling is not skipped.
- Issues with podman reporting 0% CPU usage. by @nayskutzu

### Added

- Console Tab completion for any server console: websocket `suggest command` → `command suggestions`, and `POST /api/servers/{server}/completion`. Eggs ship a `process_configuration.completion` tree (works for every app), or opt into a built-in profile via egg feature `console_completion` (e.g. `["minecraft"]` — Minecraft is also auto-detected as a convenience). The panel owns the Tab key and applies the returned `start`/`end` replace range.
- Console completion suggestions now offer exact matches the same way a trailing space would (e.g. `/gamemode` → `/gamemode`). by @nayskutzu
- Wings Backup Manager: create, list, restore, and manage Wings backups by @nayskutzu
- Now the wings agent is also able to send the server status to the panel so the panel can be a source of truth for the server status. by @nayskutzu
- Fix some issues with the downloader. by @nayskutzu


## v1.3.7.9

### Added

- Calagopus-compatible file revision history for VS Code, including revisions APIs and history tracking for HTTP and collaborative file saves.
- Calagopus-compatible asynchronous compression and decompression with websocket progress events and operation cancellation.

### Fixed

- Calagopus / VS Code websocket connections no longer get 403 from `CheckOrigin` when the client sets Origin to the daemon host (or a vscode:// scheme). by @nayskutzu
- Per server backup directory now uses the server UUID instead of the backup UUID. by @nayskutzu
- Disk I/O statistics are now reported correctly in the Docker container interface. by @nayskutzu
- Diagnostics / uploaded Wings logs now show newest lines first so recent errors are visible at the top. by @nayskutzu
- Crash auto-restart no longer races a concurrent stop/restart for the power lock (skips when a power action is already in progress).
- Runtime reconciliation no longer storm-recovers hung Docker: recovery cooldown (`docker.runtime_reconciliation.recovery_cooldown_seconds`, default 300s), skip re-recover while already in `error`, and do not reset fail count after a failed terminate.
- Directory size / recursive chown walks ignore files that vanish mid-walk (ENOENT) instead of failing the whole operation.
- Resource polling no longer Error-logs when attach races leave the server offline/error.

## v1.3.7.7

### Fixed

- Safer backup restore handling.
- Token denylist/UserUUid, qouta aware.
- Docker API hangs no longer leave servers stuck in `starting`/`stopping` forever: inspect/kill/destroy/create paths use deadlines, and `Terminate` polls with per-call timeouts (FeatherPanel#199).
- FastDL nginx `server_name` no longer falls back to the panel URL; it uses `system.fastdl.public_hostname` (node FQDN), then the SSL cert directory name, then `_`.
- FastDL now adds `www-data`/`nginx` to the `featherpanel` group and `chmod 755` on the root/data directories so nginx can read server volumes.

### Added

- Temp uploads share: `POST/GET/DELETE /api/servers/{server}/files/share` uploads a server file via multipart (init → PUT parts → complete) and returns a public URL + delete key. Large files (≥256 MiB) run as background jobs.
- Support for darwin/macOS.
- Runtime reconciliation for Docker/containerd desync: periodic cron compares Wings state to Docker, detects unresponsive inspects and ghost containers (`Running` with pid 0), surfaces `error` state + `runtime` health on the server API, and recovers safely without crash-loop restarts (FeatherPanel#199).
- `POST /api/servers/{server}/reconcile` force-reconcile action for administrators.
- Config: `docker.runtime_reconciliation` (`enabled`, `interval_seconds`, `inspect_timeout_seconds`, `stuck_stopping_seconds`, `stuck_starting_seconds`, `unresponsive_threshold`, `recovery_cooldown_seconds`).
- Live file collaboration over the server websocket (Calagopus-compatible Yjs protocol): `file collab subscribe|unsubscribe|update|awareness|save|reload` with sync/participants/saved/conflict/error events, on-disk conflict detection, and `system.file_collaboration` config.

## v1.3.7.6 

### Fixed

- PBS backups that reported **0 bytes** to the panel now fall back to parsing `proxmox-backup-client` upload stats (`had to backup … of <size>`) when snapshot-list size is missing.
- PBS default archive name is now `root.pxar` (like PVE CT backups) so PBS UI shows `root.pxar.didx` for zip-download of the full archive; restore still tries `server.pxar` for legacy snapshots.
- FastDL public URLs now use `system.fastdl.public_hostname` (node FQDN) and the FastDL bind port instead of the panel hostname / Wings API port.
- FastDL per-server enabled/directory from the Panel is applied on Sync so FastDL survives server restart/power cycles; older panels that omit `fastdl` no longer wipe in-memory FastDL state.

## v1.3.7.5

### Added

- Proxmox Backup Server (PBS) backup adapter (`pbs`): stream server files with `proxmox-backup-client` (pxar) — no local tar.gz/zip when PBS is enabled; configure under `system.backups.pbs` in `config.yml`
- `GET /api/system/backups` reports the default backup adapter and PBS status for the panel
- Disk quota support for ext4/xfs using Linux project quotas (pelican/upstream!)
- Quiet config option to suppress the startup logo and reduce log verbosity (pelican/upstream!)
- Shared storage pool transfers to skip file copy when nodes share the same volume (pelican/upstream!)
- Server container shell exec endpoint at `POST /api/servers/{server}/exec` for one-shot `/bin/sh -c` commands via Docker exec (stdout/stderr/exit code)

### Improved

- Diagnostics uploads now use the MythicalSystems pastes API (`https://pastes.mythicalsystems.org/log`) with JSON payloads
- Upstream with pelican/upstream! (JWT scope security for download, upload, transfer, websocket, and backup tokens)
- Upstream with pelican/upstream! (64 MB max config file parse size to prevent OOM from oversized configs)
- Upstream with pelican/upstream! (conditional block I/O weight only when cgroup supports io.weight)
- Upstream with pelican/upstream! (mkdirAll returns created directories and chowns new parents to the server user)
- Upstream with pelican/upstream! (close Docker inspect and archive file descriptors after use)

### Fixed

- Upstream with pelican/upstream! (do not follow symlinks when performing chmod operations)
- Upstream with pelican/upstream! (SFTP subsystem payload length check before slicing)
- Upstream with pelican/upstream! (directories created via panel are no longer owned by root:root)
- Upstream with pelican/upstream! (remove quota projects when a server is deleted)
- Upstream with pelican/upstream! (remove machine-id file when a server is deleted)
- Upstream with pelican/upstream! (use golang.org/x/sys/unix for errno and statfs handling)

## v1.3.7.4

### Improved
- Upstream with pelican/upstream! (implement security changes from ptero 1.12.3)
- Upstream with pelican/upstream! (parser correctness fixes (integer precision, nil safety, multi-variable lookup, type coercion, IfValue, XML duplicates))

### Fixed

- Fixed a bug where the container interface was not being set correctly.

## v1.3.7.3

### Added

- Added support for directory size listing in the file manager.
- `GET /api/servers/{server}/files/archive/list` — list a directory inside an on-disk archive (zip, tar, …) without extracting.
- Added support for trash bin in the file manager.
- Added support for previewing contents inside an archive.

### Improved

- Faster server start on large file trees: disk quota preflight uses cached usage (refreshes in the background) instead of blocking on a full walk every boot.
- Recursive boot-time `chown` skips files that already match the configured Wings uid/gid, reducing syscall load when ownership is already correct.

## v1.3.7

### Improved

- Upstream with pelican/upstream! (fix: preserve boolean/numeric types when panel expands template)

### Added

- Support for BIG query, search inside the file manager for file contents and more!

## v1.3.3

### Added

- Only pull relevant image for this runtime (pelican/upstream)
- chown dir when creating (pelican/upstream)

## v1.2.4

### Improved

- Implement hard link detection in directory size calculation
- Updated DockerNetworkConfiguration struct to provide detailed comments on DNS settings and internal network behavior.
- Eggs Configs Were Broken!
- Ensure correct file ownership after installation

### Added

- Added FastDL allowing for enabling/disabling and directory specification.

## v1.1.4 

### Added 

- Enhance server transfer functionality to include backup

### Improved

- Fixed server online status

## v1.1.3

### Added

- Added rate limiting for websocket messages to prevent flooding.
- Implemented a limit on the number of concurrent websocket connections per server.
- Added support for user-specific denylisting of JWTs for enhanced security.
- Introduced a new endpoint for deauthorizing users from websocket connections.
- Native Hytale server support is now available out of the box!

### Improved
- Updated websocket message handling to improve error management and connection closure.
- Refactored websocket event handling to use a new Event type for better type safety.
- Improved server suspension handling by disconnecting all open websockets and SFTP clients when a server is suspended.
- Updated dependencies in go.mod to include golang.org/x/time for rate limiting functionality.

## v1.1.2

### Added

- Enable game server ip address allocation for macvlan driver. by @Freddo3000 & @madpeteguy
- Transfer backups and install logs by @QuintenQVD0
- Added support for SFTP key-only authentication, enhancing server security. Thanks to @rmartinoscar

## v1.1.1

### Improved

- Added improved backup download functionality.

## v1.1.0

### Added

* AlwaysOnline Support for Minecraft!
* Modules support for wings!
* Added a firewall manager for servers!
* Changed the logs upload url to featherpanel api!
* Introduced robust reverse proxy support, enabling seamless domain-based access and SSL integration for servers.
* Introduced a powerful server import feature, allowing seamless migration of files from remote SFTP/FTP sources directly into your servers.

## v1.0.9

### Added

* Added option to disable checksum verification for transfers

### Fixed

* Fixed an issue that prevented server transfers from working correctly within FeatherPanel.

## v1.0.8

### Fixed

* Fixed the pool overlaping issue if you had wings installed before :/

## v1.0.7

### Added

* Native KVM virtualization support added! You can now run full VMs directly inside FeatherPanel. Thanks to @nayskutzu.
* Vastly improved configuration editing experience via new API endpoints—enabling seamless and intuitive modification of Wings settings!

## v1.0.6

### Fixed

* Fixed an issue that prevented symlinks from being properly deleted

## v1.0.5

### Fixed

* Fixed an issue where files on the "File Denylist" could still be deleted if they were inside a folder.

### Added

* Added configurable maximum redirect limit for remote file downloads in the downloader settings.

### Removed

* Removed the configure command to streamline the experience FeatherWings is now even simpler to set up!

## v1.0.4

### Added

* Ability to request logs from a route!
* Added a dedicated route to generate and retrieve detailed diagnostic reports.
* Diagnostics reports are now uploaded using mclogs instead of the old pelican pastebin server :)
* Generated OpenAPI documentation is now available at `/api/docs/ui`, with specs exposed via `/api/docs/openapi.json`. Set `api.docs.enabled: false` in `config.yml` to disable serving the documentation.
* Introduced the ability to upload diagnostics reports directly to a user-specified URL!
* Added support for updating Wings from a custom download URL when permitted via `system.updates.enable_url`, including optional SHA256 verification.
* Added a protected `/api/system/self-update` endpoint with detailed upstream error feedback, mandatory checksums for direct URL updates, optional `disable_checksum` overrides, and new configuration toggles under `system.updates`.
* Added an authenticated host command execution endpoint at `/api/system/terminal/exec`, configurable through the new `system.host_terminal` settings (enabled by default).

### Fixed

* Resolved an issue that prevented archives from being created within subdirectories due to safepath restrictions
* Fixed an issue where the self-update command failed due to incorrect repository ownership configuration.

## v1.0.3

### Fixed

* Can't make archives inside new dirs!

## v1.0.2

### Fixed

* The default dir now gets created on wings launch!

### Added

* Ability to create more types of archives!

### Improved

* Support for the latest go version!

## v1.0.1

### Fixed
* **CRITICAL:** Fixed sync.Pool panic in archive compression causing "interface conversion: interface {} is *uint8, not []uint8" error - was incorrectly putting `&buf[0]` instead of `buf` into the pool
* Fixed file compression endpoint creating multiple archives instead of single archive - partial archives are now cleaned up on error to prevent accumulation when clients retry failed requests

## v1.0.0-netv2

### Added
* Support for custom headers for wings!

## v1.0.0-net

### Fixed
* Fixes networkings inside the wings network!

## v1.0.0

### Fixed
* Fixed a bug with unit testings not being okay
* Follow featherpanel api logic `fp_<key>`

### Added
* Users can now set ignore_certificate_errors: true in their config file under the api section, which is perfect for development environments with self-signed certificates. The command line flag will still override this setting if provided.
* Users can now view the log for each request that wings receives from the panel.

### Removed
* Removed deprecated `CTime()` function from filesystem package as it was unreliable and didn't actually return creation time
* Removed outdated TODO comments that were marked as resolved

### Improved
* Fixed panic-causing config access in file search functionality by implementing proper error handling with fallback defaults
* Modernized deprecated `reflect.SliceHeader` usage in filesystem operations with safer `unsafe.Slice` approach
* Implemented comprehensive test coverage for Unix filesystem operations (12 new test functions)
* Enhanced error handling and fallback mechanisms throughout the codebase
