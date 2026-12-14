# PaNasMs backend

This repository is the Linux server side of [PaNasMs](https://github.com/PaNasMs/panasms)
(Pavlo's NAS Management System). It contains the Go HTTP/WebSocket core, the privileged Go agent
and system helpers, and the scripts that build the
`panasms-prototype` (core) and `panasms-cooling` Debian packages. The development base version is recorded in [VERSION](VERSION); published stable versions
are listed in the [project releases](https://github.com/PaNasMs/panasms/releases).

End users install PaNasMs with the one-command installer described on the
[project website](https://panasms.github.io/) and in the
[installation guide](https://panasms.github.io/docs/setup/install/). The installer and update
channels live in [PaNasMs/updates](https://github.com/PaNasMs/updates). Supported systems are
Raspberry Pi OS 13 ARM64, Debian 13 ARM64/AMD64, Ubuntu 24.04 LTS AMD64 and Armbian 26.8 (Debian 13).

## Architecture

- **Core** (`panasms-core`) serves the SPA, the HTTP API, sessions, user preferences, wallpaper,
  notifications and metrics. It runs as the restricted `panasms` service user.
- **Agent** (`panasms-agent`) authenticates users through PAM and runs authorized system
  operations behind a local Unix socket. It keeps its persistent jobs in its own database.
- **System helpers** (`panasms-system-helper`, `panasms-keys`, `panasms-password`,
  `panasms-networkd`) are Go binaries for account, key, password, network and other system
  operations. Some also run as their own systemd services, such as network access and volume
  access.
- **Package and administration helpers** handle package transitions, hardware inspection, TLS configuration, maintenance and removal.
- **Installable modules** (Files, Terminal, Cloud Sync, Containers) run as separate services and
  ship as separate signed packages from their own repositories.
- **Cooling** (`panasms-cooling`) is a separate package and service, so removing the panel does
  not stop the disk cooling controller.

The code uses `net/http`, chi, coder/websocket, `database/sql` with SQLite, PAM through cgo, and
systemd. The Go store packages own SQLite schema creation and migrations. There is no sqlc step.

## Source layout

| Path | Contents |
| --- | --- |
| [cmd](cmd) | Entry points for core, agent, cooling and the system helpers |
| [internal](internal) | API, identity, persistence, jobs, metrics, system operations and module integration |
| [management](management) | Reference implementation for compatibility tests |
| [api/openapi.yaml](api/openapi.yaml) | Management API contract |
| [api/events.md](api/events.md) | Event WebSocket protocol |
| [packaging](packaging) | Debian hooks, systemd units, udev rules, PAM policy and administration tools |
| [cooling](cooling) | Disk cooling controller packaging and device tree overlay |
| [scripts](scripts) | Package builds, source installation and one-time migrations |
| [tests](tests) | Python tests and integration tests; Go tests live beside their packages |

## Build and test

You need Linux, Go 1.26 or newer, Python 3, a C compiler and PAM development headers
(`libpam0g-dev` on Debian). PAM and SQLite require cgo. The purge tests use GNU findutils. The Python tests also need
`python3-pil`, `python3-yaml` and `python3-jsonschema`, and a checkout of
[module-files](https://github.com/PaNasMs/module-files) at `../modules/files`, because
`tests/filesystem_health_test.py` imports its backend. CI uses the same layout.

```sh
make check        # Go tests with the pam tag, go vet, Python unit tests
make check-race   # Go tests with the race detector
make build        # bin/panasms-core, panasms-agent, panasms-system-helper, panasms-keys, panasms-password
```

The test suite uses temporary data. It covers legacy schema adoption, failed and future
migrations, crashes inside migrations and jobs, journal write failures, cooperative cancellation
and job ordering. Physical power loss and hardware controllers need separate acceptance tests on
real hardware.

### Integration tests

`make check-accounts-integration` builds the workers and runs disposable account and PAM tests in
user, mount, PID and network namespaces. It needs user namespaces, `newuidmap`/`newgidmap` with
subordinate UID/GID ranges, PAM headers and the standard account tools. It never modifies host
accounts. Account commands, PAM, keys and home moves or deletion run for real; systemd and storage
discovery use fixtures. The tests compare native queries, plans and recovery reports with the
legacy Python contract.

`make check-network-integration` must run as root on an authorized test host with
NetworkManager. It creates and removes a temporary veth pair to test checkpoint handling and does
not change the management connection.

The native networking hardware tests in `internal/systemops/networknative` are opt-in.
`PANASMS_NATIVE_TEST_WIFI=wlan0` enables radio, scan and access point tests, and
`PANASMS_NATIVE_TEST_UPLINK=end0` enables an isolated veth/NAT test. Run them only as root on an
authorized test host with NetworkManager stopped and a separate way to recover the host. The access
point test checks service readiness, not a client association or DHCP lease.

### Debian packages

Build the [frontend](https://github.com/PaNasMs/frontend) first, then build the packages natively
on the target architecture. The core script refuses to cross-compile.

```sh
sh scripts/build-deb.sh ../frontend/dist
sh scripts/build-cooling-deb.sh
```

The outputs are `dist/panasms-prototype_<version>_<arch>.deb` and
`dist/panasms-cooling_<version>_<arch>.deb`. The core version comes from [VERSION](VERSION) unless
`PANASMS_PACKAGE_VERSION` is set. The cooling version defaults to 0.2.0 unless
`PANASMS_COOLING_VERSION` is set. Both scripts validate the version with `dpkg`. The cooling build
also compiles `pinctrl` and `dtoverlay` from `third_party/raspberrypi-utils`, so it needs `cmake`,
`libfdt-dev` and `device-tree-compiler`.

Pushes to `main` call the shared build workflow in PaNasMs/panasms, which builds ARM64 and AMD64
packages and feeds the testing channel. The
[build guide](https://github.com/PaNasMs/panasms/blob/main/documentation/builds.md) describes the
artifacts, source manifests and validation limits.

## Installation and operation

To install a locally built package on a Debian-based machine:

```sh
sudo apt update
sudo apt install ./panasms-prototype_<version>_<arch>.deb
sudo panasms-configure            # port 80 on a fresh installation
sudo panasms-configure --port 8080
```

Use `apt install`, not `dpkg -i`, so APT downloads the dependencies listed in `Depends` (RAID,
partition, filesystem and SMART tools, Samba and NFS, Wi-Fi tools, PAM and session support). They
install even with `--no-install-recommends`, so the distribution repositories must be reachable.
OpenSSH server is optional. `panasms-configure` without `--port` keeps the existing port. It needs
an existing non-root user in the `sudo` group and does not create an administrator.
`sudo scripts/install-prototype.sh --assets ../frontend/dist [--port PORT] [--disk-fan]` builds and
installs both packages from source in one step.

Administrators can change the HTTP port in Settings > General. The panel rejects occupied and
browser-blocked ports, restarts, and redirects the browser once the new address responds. If
startup fails, it restores the previous port. The port is stored in `/etc/panasms/web.env` and
survives upgrades. `sudo panasms-tls enable [CERTIFICATE KEY]` switches the panel to HTTPS with a
supplied or self-signed certificate, and `sudo panasms-tls disable` switches it back.

| Path | Contents |
| --- | --- |
| `/etc/panasms/panasms.env` | Runtime configuration |
| `/var/lib/panasms` | Core state |
| `/var/lib/panasms-agent` | Agent jobs and state |

Inspect `panasms-core`, `panasms-agent` and, if installed, `panasms-cooling` with `systemctl` and
`journalctl`.

`sudo panasms-uninstall --plan` previews removal. `--remove` removes the panel, and `--purge` also
removes panel-owned state. Panel-published SMB/NFS shares are unpublished. User files, Linux
accounts, RAID arrays, mounts and the cooling package stay. Review the plan before running either
mode.

`scripts/migrate-pinas.py` and `scripts/migrate-ostojaos.py` are one-time migrations for two
specific earlier prototype installations and their backup artifacts. They are not general
installers or upgrade migrations.

## Users, groups and access

The Users section reads local Linux users and groups on every request. Membership in `sudo`
(primary or supplementary) grants administration. Root, service UIDs, non-local accounts and
ambiguous duplicate-UID accounts are visible but protected. Ordinary accounts need explicit panel
access in `/etc/panasms/accounts.json`. Existing sudo users keep bootstrap access. An optional
deployment allowlist can restrict access further. Hiding a control in the UI is not an
authorization boundary; the server validates every operation.

Administrators manage account names, groups, homes, UID, expiry, password aging, forced password
changes, SSH keys and panel/SSH sessions. New accounts get a private home and panel access, with
SSH disabled. Deletion removes only the home by default and keeps shared-folder files. A busy home
returns the blocking processes and services. The panel blocks self-lockout and removal of the last
administrator. A UID change updates home ownership through `usermod`; ownership on other volumes
needs a separate decision.

Passwords follow the host PAM configuration with no extra strength policy. Own-password changes use
the `passwd` PAM stack with the caller's real UID, as `passwd` does. Administrator resets use
`chpasswd`. An expired password must be changed before the panel issues a session. Every session
is rechecked against live Linux access, UID and a revocation epoch. Password resets and access or
membership changes revoke affected sessions.

Ordinary users can use their profile, avatar, language, desktop preferences, read-only system
widgets and Files under their own Linux permissions. They cannot administer storage, network,
modules, users, services or other users' sessions and tasks. Terminal, Cloud Sync and the other
module APIs except Files are administrator-only. Security history records panel sign-ins, profile
changes, session termination and completed account and group jobs.

SSH restrictions live in `/etc/ssh/sshd_config.d/60-panasms-users.conf`. The panel validates the
effective OpenSSH configuration and reloads the service. `systemd-logind` lists and terminates SSH
sessions. Disabling an account also expires it in Linux, ends its SSH sessions and revokes managed
Samba access. Linux group changes disconnect affected SMB sessions so Samba re-evaluates access.
Removing PaNasMs keeps account state and this SSH policy, so it does not reopen access.

## Storage

The panel manages disks and mdadm RAID, partitions, filesystems, LUKS, mounts, SMART checks and
schedules, disk standby, and external NFS/SMB mounts. It does not manage LVM or a firewall. Storage
operations use server-side validation and the plan/run workflow. See
[docs/storage.md](docs/storage.md) for capabilities and recovery.

Home folders must be on a writable local Linux filesystem on permanent storage that mounts
automatically. The panel rejects USB and removable backing devices, including those beneath RAID
or encrypted volumes. These checks apply to single home creation or moves and to moving the shared
home base. Folder-selection queries list eligible roots and explain unavailable ones without
creating directories.

### Shared data volumes

PaNasMs adds local, non-service users to the `users` group. Writable local data volumes mounted
below `/srv`, `/mnt` or `/media` give that group write access at the filesystem root, and default
ACLs pass it on to new directories. Existing children keep their permissions. Files an application
creates as private stay private.

The Go `panasms-volume-access` service applies this to new mounts, including boot and on-demand
mounts. It reads the kernel mount table and local account data and does not walk files. It skips
the running system's filesystems and their aliases, system fstab targets, read-only volumes and
bind-mounted subdirectories. A data partition on the system disk is still eligible. FAT, exFAT and
NTFS use a shared group and mount masks instead of ACLs. Such volumes mounted earlier with private
masks must be detached and attached through Disks once. The service never force-unmounts a busy
volume. It cannot override permissions on remote SMB/NFS mounts.

### HDD standby

The Go system helper checks non-system SATA HDDs every 30 seconds. It measures continuous idle time
from kernel read, write, discard and flush counters and in-flight I/O, then requests standby after
the configured timeout. It disables hardware standby timers on managed disks and does not change
APM settings. Normal filesystem access wakes a disk, which can take a few seconds.

Disks backing system, boot or swap are excluded, including disks below encrypted RAID. RAID
maintenance and SMART self-tests postpone standby, and the helper only stops a disk whose SMART
status it can read. PaNasMs RAID and SMART operations share a lock with the controller. A restart,
disk replacement, configuration change or monitoring gap restarts the idle interval. Observations
live in `/run`, so monitoring never writes to data disks. The storage API uses the native controller.

## Shared folders

The native `panasms-system-helper` manages local SMB and NFS publications as part of core. External SMB/NFS
mounts are a separate storage feature. The `/sharing` page has folder and connection tabs, and each
user's SMB access and password sync status is on their Security tab in Users. A folder can be
published over SMB, NFS, both or neither. Removing a publication never removes files. Legacy NFS
exports stay visible and editable.

- SMB access is enabled per Linux user. A share grants read or write access to users and groups,
  and Linux permissions remain the upper limit. Editing a folder's owner, group or mode is
  non-recursive and separate from publishing.
- A successful PAM login, own-password change or administrator reset updates the SMB password. The
  plaintext passes only through stdin in memory and is never stored in settings, jobs or logs. A
  failed sync shows on the account and in a login notification. A partial own-password failure
  still revokes sessions.
- `panasms-sharing.timer` checks Linux account state every 30 seconds (with up to five seconds of
  timer slack). Locks, expiry, UID changes and password changes made outside the panel revoke stale
  SMB access. Users without SMB access need no Samba credentials.
- NFS uses explicit client IP or subnet allowlists, numeric UID/GID and `root_squash`, without
  Kerberos, so use it only on trusted networks. Remote root does not administer a published folder.
  Per-user SMB restrictions do not apply to NFS, which uses Unix permissions.
- Shares published over both SMB and NFS disable Samba oplocks and use strict locking. Tests with
  real SMB3 and NFS4 byte-range lock conflicts cover the deployed kernel. SMB-only shares keep
  Samba's caching defaults.
- The managed files are `/etc/samba/panasms-shares.conf` and
  `/etc/exports.d/panasms-shares.exports`, and the root-only state is `/etc/panasms/sharing.json`.
  A persistent transaction journal restores the previous files and state after a failure or on
  agent startup. If someone edits a managed file by hand, the panel blocks further edits until an
  administrator restores it. The panel leaves unrelated configuration alone.
- A new installation replaces the Samba config only if it is the verified distribution default,
  and keeps the original. A customized Samba server needs manual review and the managed include.
  Guest access and automatic home or printer shares stay off. Removal stops managed publication,
  keeps user files and restores an unchanged installer-owned global config from its backup.

A published folder must already exist on a mounted local data volume. The root filesystem and
re-exports of remote mounts are rejected. Export paths with spaces or configuration metacharacters
are not supported. SMB volume UUID checks and NFS mountpoint guards stop the panel from publishing
the empty directory left when a mount disappears. Published folders block destructive operations
on their volume.

References: [smb.conf](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html),
[smbpasswd](https://www.samba.org/samba/docs/current/man-html/smbpasswd.8.html).

## Network

Network changes need confirmation within two minutes, or they roll back. Each interface keeps its
existing manager. NetworkManager uses D-Bus checkpoints. Native systemd-networkd gets a dedicated
`.network` file, and Netplan-backed Ethernet gets a dedicated YAML file instead of edits to
generated files. An independent service restores unconfirmed networkd and Netplan changes, also
after a reboot, from a durable rollback record written before the change. The editor selects
physical interfaces individually and protects Docker and other system interfaces. Configurations
it cannot represent are read-only.

NetworkManager is optional. Without it, on an active networkd system, the Go native service uses
wpa_supplicant for Wi-Fi authentication, hostapd for access points, dnsmasq for DHCP and DNS, and
policy routing with nftables for NAT on the selected uplink. Radio state is per adapter. Sharing
overlays do not rewrite wildcard interface definitions.

A packaged udev rule uses `usb-modeswitch` to switch Realtek USB Ethernet adapters that first
appear as a driver CD-ROM (`0bda:8152`) to Ethernet mode. It matches only devices with a USB
mass-storage interface and targets the exact bus and device address, so ordinary RTL8152
interfaces are untouched. The rule runs on attachment and during installation, and package
removal deletes it. The switch message comes from the
[USB_ModeSwitch device discussion](https://www.draisberghof.de/usb_modeswitch/bb/viewtopic.php?t=2972).

### Portable access

`panasms-network-access.service` is a Go controller for fallback Wi-Fi and direct USB Ethernet,
configured in Settings > Network. On a new installation with an AP-capable adapter, it enables
fallback Wi-Fi with a random SSID and password after a 90-second wait without a local Ethernet,
Wi-Fi or USB link. It does not test internet reachability, and Docker interfaces do not count. An
active fallback access point stays up while clients are connected, even after another link
returns. Saved Wi-Fi connections are kept. Stop the fallback network before choosing a saved
network by hand. Connection-sharing adapters are excluded. A manual Stop suppresses fallback until
reboot or until settings are applied again.

Save the generated Wi-Fi credentials before taking the NAS offline. They are shown in the settings,
printed by an interactive `panasms-configure`, and available to a local administrator through
`sudo /usr/lib/panasms/panasms-system-helper network-access credentials`. Keep this output
private.

USB networking works on the Pi 4/5 USB-C port, Pi Zero data ports, or a single enabled and unused
Linux USB device controller. Pi boot configuration changes need a reboot. Boards that need a
board-specific overlay are reported as unsupported and left unchanged, as are systems with several
or busy controllers. The installer owns only its marked boot block and the PaNasMs profiles. You
need a data cable and the NAS's own power supply. The link carries Ethernet, not raw storage, so
use the web panel or shared folders. Linux and macOS use the gadget network directly; Windows may
need an RNDIS driver.

USB and fallback Wi-Fi also answer captive-portal probes. Known OS connectivity-check names resolve
to a reserved `.2` address in the direct network, which redirects HTTP probes to the panel on its
current port. The redirect never accepts credentials. Other DNS queries are forwarded, and LAN,
ordinary access points, connection sharing and HTTPS are not redirected. This is legacy HTTP probe
discovery, not an RFC 8908/8910 CAPPORT API, so DHCP option 114 is not advertised. Whether the
client OS opens a "Sign in to network" prompt is up to the client, especially when another
connection already has internet access. The panel address shown in Network can always be opened by hand.
Direct-network DHCP leases start at `.20` in an unused private subnet.

The controller's root-only configuration is `/var/lib/panasms-agent/network-access/config.json`.
Transient state is in `/run`, so polling does not write to data disks. The controller respects
network rollback and package-maintenance locks, removes its listeners, alias and rules when direct
access stops, and restores them after a restart or interface recovery. Package removal stops only
its own profiles and removes its own USB configuration; boot changes take effect on reboot.

## Cooling

The `panasms-cooling` package keeps disk cooling running independently of the panel. A new
cooling configuration does not control any disk-bay GPIO. Advanced disk settings select external
power PWM (two-wire, GPIO27 by default) or built-in fan PWM (four-wire, GPIO18 at 25 kHz with a
GPIO24 tachometer). Pin numbers are BCM. Disk-bay GPIO control requires a Raspberry Pi 5 with RP1
GPIO. Mode changes check pin ownership and wait for the controller to acknowledge them, and restore
the previous configuration on failure. CPU cooling is configured separately in Settings > General
and requires writable active thermal trip points.

While all disks sleep, the controller probes whether SMART temperature reads preserve standby.
Readable temperatures steer the fan, with off/on hysteresis at 35/37 °C. For unreadable sleeping
disks, CPU temperature supplies a fallback: off below 50 °C (on again from 52 °C), 25 % below
60 °C, 50 % below 65 °C, 75 % below 70 °C and full speed from 70 °C. With mixed disks, the highest
demand wins: an unreadable sleeping disk never cancels cooling required by another disk.

The controller uses explicit power-state exit codes and treats command failures as unknown, not
asleep. Timeouts, missing readings and concurrent block I/O cause retries with a persisted backoff
from two minutes to one hour. A successful probe that wakes the disk with unchanged kernel I/O
marks it unsupported in `/var/lib/panasms-cooling/sleep-reads.json`; subsequent standby probes stop.
A disk that leaves standby is reported as unknown until a fresh sample confirms its state. Legacy
negative cache entries are retried once because older versions also cached transient failures.
SMART reads do not change the block I/O counters used by the idle controller.

Standby temperature freshness (`observedAt`, `stale`, `sleepTemperature`) is independent of full
SMART health/attribute freshness (`smartObservedAt`, `smartStale`). A fresh temperature does not
make cached SMART attributes current; the UI labels their original observation time separately.

Capability detection is read-only and separate from the controller heartbeat. The installation
hardware report includes `supportedCooling`, and the cooling API rechecks it at runtime. A
temperature sensor alone does not enable fan controls, and a supported GPIO controller does not
prove a fan is connected. SMART and temperature polling stay configurable without fan control.

## Modules and catalog sources

Administrators manage catalog URLs from the repository icon in Modules. The official
`https://panasms.github.io/module-registry/` source is added by default. Removing a source keeps
installed modules, and with no sources the panel still accepts module archive uploads. The list is
stored in `/etc/panasms/module-sources.json`.

A custom HTTPS repository publishes `catalog.json` (schemaVersion 1 with a unique catalog id),
`catalog.sig` (an Ed25519 envelope) and `keys/<signer>.pem` (an Ed25519 public key). Choose a
unique publisher id; `panasms-*` is reserved. The catalog and module archives must be signed with
that publisher's key. The add dialog shows the key's SHA-256 fingerprint before trusting it, so
compare it with a fingerprint the publisher supplied separately. Changing the key requires explicit
reconfiguration, and the panel rejects a known publisher id with a different key.

Use the official registry as a template. Each module has `id` and `releases`, and each stable
release lists its signed `manifest`, HTTPS archive `url`, byte `size`, `sha256` and
`channel: stable`. Archives use the PaNasMs bundle format and the
[Module SDK](https://github.com/PaNasMs/module-sdk) signing procedure. Size limits, hashes,
signatures, compatibility and dependency checks are the same for every source. Downloads may
redirect over HTTPS, for example to GitHub release assets. Repository URLs cannot contain
credentials, query parameters, fragments or nonstandard ports.

Sources have priority in configured order. A duplicate module id from a later source is reported
and ignored, and an update cannot replace a module with another publisher's module. An unavailable
source reports its own error while the others keep working. Removing the last source of a custom
publisher removes its trusted key but keeps its installed modules running.

## System updates

Settings > System updates handles signed stable and testing releases, checks, downloads, automatic
installation windows and rollback. The default is the stable channel with notifications only. A
separate systemd worker with its own journal performs the update and survives package replacement.
It updates the core package and, when the release carries it, an installed `panasms-cooling`
package in the same transaction; it never installs cooling where it is absent. Cooling keeps running
during the backup, its package restarts it, and the update rolls back if cooling does not come back.
The updater does not upgrade the Linux distribution. It stops if APT would install or remove other
system packages; update those dependencies separately first. The
[update lifecycle](https://github.com/PaNasMs/panasms/blob/main/documentation/system-updates.md)
documents publication, trust, backup and recovery.

Sharing rollback restores its JSON and generated Samba/NFS files as one verified pair, including
file absence and permissions. While recovery is incomplete, the guard deliberately keeps the
agent, panel and sharing services stopped. After resolving the reported I/O failure or inspecting
conflicting external edits, an administrator can retry without the panel:

```sh
sudo /var/lib/panasms-updates/worker/runner retry-rollback
```

This root-only command uses the retained update worker, the existing transaction, paired archive
and recorded service state. It does not bypass foreign-file checks or clear an unresolved guard.
A failed retry retains `recovery-required` and the evidence; do not delete the guard or sharing
journals to force services to start. Backups created before paired-sharing support require manual
recovery rather than this automatic rollback path.

## Jobs, cancellation and recovery

Account and storage changes go through a plan, confirmation and run workflow, and each run is a
persistent job. The agent marks a job as running in its database before the helper starts. If
journal writes fail, the agent refuses new changes until database access returns and the agent is
restarted.

The job list exposes `canCancel`, `cancelRequested`, `needsReview` and an optional `recovery`
report. Queued jobs can be cancelled. Running helpers accept cancellation only at safe checkpoints,
which exist for module download and staging, home-copy preparation and Files staged copies.
Partition writes, formatting, package configuration and committed changes always run to
completion. RAID maintenance has separate pause and resume controls.

When the agent restarts, queued jobs become cancelled and running jobs become interrupted. The agent
never replays commands or credentials. The administrator inspects the actual state, runs a pending
home or module recovery or finishes package configuration, then acknowledges the result.
Inspection waits until no other task runs. Interrupted formatting or RAID changes are inspected and
never presented as reversible.

`POST /api/v1/manage?view=cancel|recover|acknowledge` takes `{ "id": "..." }`. Recovery reads
current state and does not repeat the original operation. Explicit recovery actions use the same
plan, confirmation and run workflow as other jobs.

Files publishes a copy from a sibling staging directory only after copying finishes. Cancellation
deletes the staging copy and keeps the source. An interrupted cross-filesystem move can leave both
copies and a journal, so inspect them before deleting or retrying. This is not a snapshot and
cannot undo formatting, deletion, changes to the source during the copy or power loss.

Alerts carry a severity whether or not they are active. Task notifications include the job details
and recovery context. Failures detected before any change can be recorded as needing no review.
Failed or interrupted operations with an uncertain outcome stay reviewable. Acknowledging an
operation resolves its task alert, and each user can dismiss resolved notifications. Clearing
notification or job history keeps unreviewed failures, interrupted operations and idempotency
records, and does not reset an active hardware condition.

## Native system-operation workers

The agent sends account, group, SSH, session, service, package, power and HTTP-port operations to
`panasms-system-helper` in the host mount namespace. The helper rechecks Linux identity and access,
updater state and the confirmed plan before it changes anything. `panasms-system-helper routes`
lists the supported routes. Unknown operations are rejected before execution.

`panasms-keys` edits SSH keys and removes home contents in a separate process running with the
target user's credentials. The parent process only removes the verified, empty home directory.

Bulk home relocation (`homes.*`) and SMB/NFS publication also use the native helper. Account
callbacks invoke the same native sharing service, and login/password synchronization uses an
isolated `sharing sync` helper with stdin-only credentials. The reconciliation timer, startup
recovery, Samba preexec check and publication installation/removal use Go. Package-transition
capability verification still uses the compatibility metadata CLI; it is not a mutation fallback.

Sharing operations use `/var/lib/panasms-agent/sharing.lock`, outside the agent's temporary runtime
directory, so restarting the agent cannot create a second lock owner. Recovery accepts existing
Python transaction journals and upgrades recognized generated Python preexec hooks while preserving
external edits. The journal can also snapshot the legacy NFS exports file during native updates.
Native activation requires the preceding compatibility update, verified against the installed
package and its configured files. A pristine fresh installation uses a separate installer ticket;
skipping the compatibility update is refused. Activation commits a version- and nonce-bound receipt
before ordinary sharing operations are enabled.

After `panasms-uninstall --remove`, run `sudo apt-get purge panasms-prototype` to purge the retained settings later.

Reinstalling retained sharing configuration requires a completed
compatibility configuration and exclusive maintenance. Because removal also removes
`panasms-maintenance`, use the system lock directly for this case:

```sh
sudo flock -n /run/lock/panasms-maintenance.lock env PANASMS_MAINTENANCE=1 apt-get install ./panasms-prototype.deb
```

Pending updates, incomplete activation and changed retained files require recovery before
reinstallation. Removal can unpublish a verified interrupted activation without committing it;
the installer preserves its activation evidence. A package purge is not proof of a pristine
installation: installer ownership records, the locked service account and compatibility/activation
recovery evidence can remain. A fresh installation refuses those records instead of guessing that
an earlier setup completed. Preserve retained evidence and complete administrator-assisted recovery
before attempting a fresh installation; neither a direct package purge nor removal of three
bookkeeping files certifies that sharing recovery state is safe to discard.


Supported updater rollback uses a paired snapshot of sharing policy and generated SMB/NFS files.
It refuses unresolved journals, foreign edits, or changed SMB account state that cannot be restored
from a configuration-only backup. Samba's password database is not included or reverted. If the
managed account records differ from the backup (including enabled state, UID, synchronization status,
or password revision), rollback stops before restoring policy and preserves the current files.
This requires administrator-assisted account recovery; Shared folders → Restore does not reconcile
credentials. After recovery, retry the retained updater with
`sudo /var/lib/panasms-updates/worker/runner retry-rollback`.

Before a manual rollback starts, the updater simulates installing the saved packages. If a
previous release needs a system dependency that has since been removed, install that dependency
and request the rollback again. Existing recovery transactions continue with their recorded owner.

Package conversion changes only recognized native preexec hooks and never starts an inactive SMB/NFS
server. Arbitrary manual downgrades to older packages without the preparation contract are not a
verified rollback path.
An interrupted activation from a native source can convert only its verified SMB hooks under the
paired rollback guard. Retrying that conversion preserves state, NFS files and activation metadata;
an interrupted activation from the Python preparation source needs no hook conversion.
For an interrupted sharing publication journal, use Shared folders → Restore, or run
`panasms-system-helper sharing recover` as root. Keep an invalid journal and the root-only
configuration backups for diagnosis instead of deleting them to bypass recovery.

The package build checks its staged contents for Python executables, modules and interpreter dependencies. Source builds and compatibility tests still use Python.

## API contract and migrations

[api/openapi.yaml](api/openapi.yaml) documents the core query schemas, the preview and submission
protocol and the job lifecycle. `ManagementViews` maps query names to response schemas. Module
queries and action parameters belong to each module. Native smartctl and Samba fields stay open to
extension. Generate frontend types with `npm run generate:api` in the frontend checkout. The API
contract tests need `python3-yaml` and `python3-jsonschema`.

Core state and agent jobs use separate SQLite databases with WAL, `synchronous=FULL` and one
atomic transaction per migration. Append new migrations and never edit an applied one. The
checksum journal `panasms_migrations` rejects changed, missing or future schemas. The legacy core
`schema_version=1` marker remains for compatibility. A downgrade restores the matching package,
configuration and database snapshot through the updater instead of running old migrations on a
new schema.

## External connections

Google and GitHub account linking and optional panel sign-in, and Dropbox account linking, use
OAuth credentials registered for each NAS. See
[external connections](https://github.com/PaNasMs/panasms/blob/main/documentation/external-connections.md)
for the architecture, setup and Cloud Sync handoff.

## Related repositories

[PaNasMs](https://github.com/PaNasMs/panasms) ·
[Frontend](https://github.com/PaNasMs/frontend) ·
[Module SDK](https://github.com/PaNasMs/module-sdk) ·
[Module registry](https://github.com/PaNasMs/module-registry) ·
[Updates](https://github.com/PaNasMs/updates)

## License

Original code is licensed under [Sustainable Use License 1.0](LICENSE). See [NOTICE](NOTICE) for
third-party components.

Files 0.3.16 introduces the user-scoped `file.git-switch` management action.
Core 0.2.20 authorizes it for panel users; the module enforces filesystem access,
clean-tree checks and repository locking under the user's Linux identity.

## Local network name

Settings → General allows administrators to change the system hostname. The panel
shows its actual mDNS address, for example `http://panasms.local/`, including a
custom HTTP port. The package installs Avahi and preserves the existing hostname.
It advertises on physical Ethernet/Wi-Fi, USB gadget networking and bridges/VLANs
backed by those interfaces; Docker-only interfaces are excluded. Both wired and
wireless connections may advertise the same name. Clients choose an address;
existing connections do not migrate seamlessly when an interface disconnects.

Discovery requires mDNS support on the client and multicast on the local network.
Guest isolation and routed networks can prevent it; the IP address remains usable.
Avahi may choose a suffixed name if another device already uses the requested name;
the settings page shows the actual advertised name. HTTPS certificates must cover
the chosen name. Hostname changes retain a recovery journal and restore previous
settings after an interrupted or failed change.

## External shutdown power board

On Raspberry Pi 5, Settings > General > Power control can configure an external
power board with an active-high OFF input. BCM GPIO25 (physical header pin 22) is
the default; support is disabled until explicitly enabled. Wire the board before
enabling this feature. The Pololu circuit uses a 1 kΩ series resistor from GPIO
to OFF and a 10 kΩ pull-down from OFF to the shared ground. Do not connect 12 V
to a GPIO. The external board must actually cut the supply after OFF is asserted.

The administrator-only `GET/PUT /api/v1/power-control` API accepts
`{"enabled":true,"gpio":25,"expected":{"enabled":false,"gpio":25}}`.
`expected` is the configuration read before editing; a stale save returns HTTP 409. It persists a marked block in
`/boot/firmware/config.txt`, using `dtoverlay=gpio-poweroff,gpiopin=25`.
Configuration changes require a restart; saving does not drive GPIO or load/remove
a live overlay. The kernel keeps the line low while running and asserts it at the
final power-off stage, after normal OS shutdown. A restart does not request power
cut-off. This does not turn a physical ON-only button into a shutdown button.

The response separates `config` from `activeGPIO` and reports `rebootRequired`.
Until a restart, the previous active pin remains reserved as well as the newly
configured pin. Cooling and OLED settings share this reservation and a cross-process
lock. Other kernel consumers and active pin functions are checked before enabling
a new pin. Existing unmanaged gpio-poweroff overlays are rejected rather than
silently replaced. Move wiring only with the power supply disconnected.

To disable, save `enabled:false` and restart; the active driver remains installed
until that restart. Verify both orderly power-off and restart on the assembled
hardware before relying on unattended shutdown.


### OLED storage and activity

The optional 128×64 display uses one large IP/CPU/disk-temperature layout.
Older layout settings migrate to this layout while retaining hardware settings.
The OLED language is independent of the browser language (English, Russian or Ukrainian).

Automatic task pages show system-managed RAID recovery/check/reshape, core jobs
lasting at least ten seconds, system update phases, and file transfers streamed
through the core Files API. Percentages are measured; unknown progress shows the
operation state and elapsed time. Direct cloud-provider downloads and transfers
outside PaNasMs (for example SMB) are not tracked by this feed.

Events interrupt the current page for **20 seconds** by default, configurable
from 15 to 60 seconds. Critical events preempt ordinary messages; repeated events
are coalesced. Active problems remain in the page rotation until resolved. Task
and event auto-display can be disabled separately. CRC-only warnings acknowledged
by a current administrator are suppressed only while the disk identity and counter
match exactly; new CRC errors, other SMART faults and temperature warnings remain
visible. Event frames do not include a web-interface footer. No private filenames, full
paths, usernames or raw error messages are exported to the physical display.

The core publishes a bounded snapshot to `/run/panasms-core/oled.json`, reusing
its existing storage, job and notification monitoring. The OLED daemon does not
poll SMART or wake disks for additional health reads. A snapshot older than 30
seconds is unavailable, never presented as current. Before the core is ready,
the display can show service startup (after the OLED daemon itself has started).
Early firmware/bootloader output is not covered.


### Interrupted home relocation

Home-folder settings offer recovery for `/var/lib/panasms-agent/home-move.json`.
Recovery retains destination copies before commit. After commit it verifies the
saved account identities, home paths, default home base and destination folders
before deleting the old tree. If an account or default path was changed separately,
recovery deliberately stops and retains its journal and copies.

An administrator should preserve the journal and both trees, compare `getent passwd`
and `/etc/default/useradd` with the journal, and inspect the saved destination and
account UID/GID. If the committed destination is healthy and the account identities
still match, restore only the journaled `new` home paths and `target` default base,
then retry recovery from settings or run `panasms-system-helper homes recover` as
root. If these conditions cannot be established, retain the evidence for manual
account/data recovery. Do not delete the journal or maintenance marker to bypass
failed checks; `/run/nologin` may be owned by a different maintenance operation.

Cooperative cancellation stops and reaps the copy worker. Killing only the helper
with SIGKILL can leave an orphan copy worker; inspect and stop that specific worker
before manual recovery. This does not authorize deleting the retained destination.


### Module lifecycle maintenance and recovery

Module changes prepare private files while ordinary requests remain available.
Activation briefly requires exclusive system maintenance. A pending transaction
intentionally blocks every installed module proxy and extension, including
unaffected modules: an orphan or interrupted registry cannot safely establish
which module code should receive new requests. Core administration remains
available when startup recovery refuses unchanged evidence; Modules offers the
recorded recovery operation. A restore that changes files and then fails remains
a hard agent-start failure; inspect the reported transaction state before resuming.

Finish module work before changing modules. A legacy service without the SDK
maintenance protocol remains blocked while running; a zero activity response
alone cannot exclude a background task starting during activation. In System
services, stop that module's service after finishing its work, then retry its
module update or removal. Do not delete transaction directories or lock files to
bypass checks. If background work prevents recovery, wait for it to finish; only
an administrator should decide whether stopping its service is appropriate.
Native recovery also understands the old three-field journal. The retained
Python handler refuses native journals and unknown transaction directories.

### Home Assistant API v1

The optional listener starts on TCP 18444 only after root provisions a TLS
identity and the core restarts. The panel and its login cookies have no routes
on this listener. Pair from a trusted local terminal with
`sudo /usr/lib/panasms/panasms-admin home-assistant pair USER`. Keep the grant
ID for revocation. Enter the displayed credential only in the Home Assistant
integration. It combines the certificate SHA-256 pin and a random 256-bit bearer
token. The NAS stores its digest. Protect the original identity file in
`/etc/panasms/home-assistant` when restoring the same device. Provision a
separate identity on each NAS.

Avahi advertises `_panasms._tcp` with the certificate digest as TXT field
`id`. Discovery does not authorize a client. Verify the pinned certificate and
send the token in the Authorization header with the Bearer scheme.
`GET /v1/state` returns the latest cached snapshot. `GET /v1/events` upgrades
to a WebSocket and immediately sends a complete snapshot, then a new one
every five seconds. Reconnect with the same credential. A snapshot contains
`version`, `id`, `name`, Unix seconds in `observedAt`, `stale`, `scopes` and
`sensors`. Missing values are unavailable. Data older than 45 seconds expires.

Monitoring grants cannot submit commands. Optional arguments to pair are
`power`, `cooling` and `backup=PLAN_ID`. A JSON POST to `/v1/commands` accepts
one `action`. Power allows `reboot` and `poweroff` without another prompt,
cooling allows `quiet`, `balanced` and `performance`, and `backup` starts
only the bound plan. HTTP 202 acknowledges acceptance. Never retry a command
automatically after losing its response. Use
`sudo /usr/lib/panasms/panasms-admin home-assistant revoke ID` to revoke
one grant. Streams recheck the grant every five seconds and administrator
identity every 30 seconds. A new connection always checks both.

### Module catalog trust

The agent verifies the official schema 1 catalog signature before checking its Unix
issue and expiry times. It accepts a lifetime of at most 30 days and allows five
minutes of clock skew for issuance. Keep the root-owned file
`/etc/panasms/official-catalog.json` across upgrades and key changes. It records
the newest accepted timestamp and SHA-256. A damaged record blocks refresh until
an administrator restores the latest trusted copy. Third-party catalogs keep
their existing signature policy.

To revoke a module key, update the root-owned file
`/etc/panasms/module-keys/revoked.sha256` through the independent system trust
channel. Use one lowercase SHA-256 digest of the DER SubjectPublicKeyInfo per
line. Install the complete list atomically with mode 0600. A malformed entry
blocks key lookup. Revocation covers aliases, downloaded catalogs and local
package installation. Inspect installed modules separately. Provision a new
public key and publish a newer catalog before resuming imports. Older clients
need the core update to enforce these checks.

### Home Assistant MQTT discovery

For monitoring with the built-in MQTT integration, enable discovery in Home
Assistant and use its existing broker. No custom component, panel access or
pairing command is required. The core publishes one device with 14 sensors
from its monitoring cache. It never subscribes to commands. This setup
uses the default `homeassistant` discovery prefix.

Provision a broker account that can publish to
`homeassistant/device/<device-id>/config` and `panasms/<device-id>/#`.
Use the exact device ID in access rules. The ID is `panasms_` followed by the
first 15 lowercase hex digits of SHA-256 over `panasms-mqtt:` and the trimmed
system machine ID. Keep machine IDs unique across cloned systems.

On the NAS, store a JSON object with `url`, `username` and `password` as a
systemd encrypted credential named `panasms-mqtt`. Use a trusted TLS endpoint
such as `ssl://broker.example.org:8883`. A `tcp://` URL sends credentials and
sensor values in cleartext. Only use it on a trusted isolated network.
Never put the password in a command argument or the unit file. Feed JSON
through standard input to `systemd-creds encrypt --name=panasms-mqtt - /etc/panasms/mqtt.cred`.
Create a drop-in for `panasms-core.service` with these lines.

```ini
[Service]
LoadCredentialEncrypted=panasms-mqtt:/etc/panasms/mqtt.cred
```

Reload systemd and restart the core when it is idle. The device appears
automatically in MQTT. The broker retains discovery and availability, while
state expires after 75 seconds. The core publishes every 15 seconds and
announces the device again on reconnect. To disconnect, remove the drop-in,
reload systemd and restart the core. Revoke the broker account and clear
the retained discovery and availability messages for that device.
