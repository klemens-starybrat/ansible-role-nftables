# Platform notes

Findings verified on the development VM, not reasoned from memory. Re-verify
if any of these versions move.

## Versions observed

| Component | Version |
| --- | --- |
| Debian | 13.7 (trixie) |
| Kernel | 6.12.107+deb13-amd64 |
| `nftables` package | 1.1.3-1 |
| `nft --version` | v1.1.3 (Commodore Bullmoose #4) |
| systemd | 257 (257.13-1~deb13u1) |

Observed 2026-09-15. The tests also passed on a Debian 13.8 VM with kernel
6.12.123+deb13-cloud-amd64 and the same systemd (2027-01-01).

## 1. `include` of a glob that matches zero files

Not an error. Both of these return 0 with an empty `/etc/nftables.d`:

```
include "/etc/nftables.d/*.nft"          # at top level
... inside a chain block                  # same result
```

A literal `include "/etc/nftables.d/nope.nft"` of a missing file *does* fail
with `Error: File not found`.

**Consequence for the role:** the include line is emitted unconditionally and
no placeholder fragment is shipped. The include directory must still exist —
only the glob is forgiving, and the role creates the directory before the
config is rendered.

## 2. The shipped `nftables.service`

`/usr/lib/systemd/system/nftables.service`, verbatim:

```ini
[Unit]
Description=nftables
Documentation=man:nft(8) http://wiki.nftables.org
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
DefaultDependencies=no

[Service]
Type=oneshot
RemainAfterExit=yes
StandardInput=null
ProtectSystem=full
ProtectHome=true
ExecStart=/usr/sbin/nft -f /etc/nftables.conf
ExecReload=/usr/sbin/nft -f /etc/nftables.conf
ExecStop=/usr/sbin/nft flush ruleset

[Install]
WantedBy=sysinit.target
```

This confirms the assumptions behind the reload-never-restart rule:

- `ExecReload` is a plain `nft -f`. It does not flush anything first, which is
  why the ruleset file must open with the delete-then-create idiom — otherwise
  every reload would append a second copy of every rule.
- `ExecStop` is `nft flush ruleset`, which wipes **the entire ruleset**, not
  just the managed table. A restart therefore destroys tables belonging to
  Docker, libvirt, fail2ban and CrowdSec as collateral damage, on top of
  leaving the host unfiltered between stop and start. Hence `state: reloaded`.
- `Type=oneshot` with `RemainAfterExit=yes`: the unit reads as "active" after
  a successful load even though no process persists.
- Ordering is `Before=network-pre.target` with `DefaultDependencies=no`, so the
  ruleset is in place before interfaces come up at boot.

The `ExecStop` behaviour above is what `nftables_override_execstop` addresses.

## 3. Does `nft -c -f` require root?

Yes. As an unprivileged user it fails before parsing anything useful:

```
netlink: Error: cache initialization failed: Operation not permitted
```

**Consequence for the role:** the `validate:` hook on the config template only
works when the task runs as root, so the role must be used with `become: true`.
Verified that `nft -c -f` succeeds against a file whose target table does not
exist yet (the delete-then-create idiom is checked, not executed), so a
completely fresh host validates fine.

`nft -c -f` has no side effect on the live ruleset — confirmed by checking that
`nft list ruleset` stayed empty across several successful checks.

## 4. `destroy table` availability

Available and idempotent on 1.1.3: `nft destroy table inet doesnotexist`
returns 0.

The role still uses the three-line `table` / `delete table` / `table { ... }`
idiom, because it works on nft versions that predate `destroy` and there is no
concrete benefit here to requiring a newer one.

Related: `nft delete table` on a missing table returns 1. This only matters for
the deadman switch, where the table is guaranteed to exist by the time the
timer fires.

## 5. `systemd_service` with `state: reloaded` on a stopped unit

`ansible.builtin.systemd_service` does **not** fail when the unit is loaded but
inactive. It substitutes a start, reports `changed`, and the unit ends up
active. Verified against a `disabled` + `inactive` `nftables.service`.

Two caveats that keep the documented task order necessary anyway:

- The substituted start leaves the unit **still disabled**, so it would not come
  back after a reboot. Enabling has to be its own task regardless.
- The start runs `ExecStart` against whatever is on disk, so relying on the
  handler alone would apply the ruleset outside the deadman window on a fresh
  host.

Ordering requirement stands: ensure `enabled: true` and `state: started`
in a regular task before any handler can fire.

## 6. What `nft -c -f` catches

| Case | Result |
| --- | --- |
| Set referenced before it is defined in the same file | Accepted (rc 0) |
| Reference to a set that is never defined | **Rejected** (rc 1, `No such file or directory` pointing at `@setname`) |
| Syntax error | **Rejected** (rc 1, with line and column) |

Forward references within a file are fine, so set definitions do not have to
precede the rules that use them. A typo in a set name is caught at validate
time rather than at reload time, which is the case that matters.

## Delete-then-create leaves other tables alone

With a `table ip decoy` present, applying and re-applying a ruleset that uses
the three-line idiom left `decoy` intact and did not duplicate any rule in the
managed table. This is the property the whole design depends on.

## `systemd-run` unit names

```
$ systemd-run --on-active=180 /usr/sbin/nft delete table inet filter
Running timer as unit: run-p1806-i2106.timer
Will run service as unit: run-p1806-i2106.service
```

Auto-generated unit names are unique per invocation, so a later run can't tell
which timer an interrupted one left behind. The role therefore passes
`--unit=nftables-deadman`, so that it can find and stop that timer, and
`--collect`, so that the name can be used again after a failure.

## Ubuntu 26.04

Checked 2026-12-29 on Ubuntu 26.04.1 with nftables 1.1.6-1:

- The role applies cleanly and a second run changes nothing.
- `ufw.service` is enabled and active on a stock install while `ufw status`
  says `inactive`. `ENABLED=no` in `/etc/ufw/ufw.conf` is the reliable signal.
- Upgrading the `nftables` package runs `try-restart` on the unit. With the
  shipped `ExecStop` that flushes every table, including fail2ban's bans.
  `nftables_override_execstop: true` avoids this.

## A dropping output policy cuts off IPv6

Conntrack marks neighbour discovery `untracked`, so the output chain's
`ct state established,related` does not match it. Unless it is accepted by type,
a host that drops output can neither ask for its neighbours' addresses nor answer
for its own, and IPv6 fails with "No route to host".
IPv4 is not affected, because ARP does not pass an `inet` table.

It can also cut off the run that applies it. Connection tracking starts only when
the first ruleset that uses `ct` is loaded. On a fresh host the next packet of
Ansible's SSH connection is a reply, which counts as `new` and is dropped. Hence
the rule that accepts TCP packets with ACK but without SYN, and the check that the
deadman is still armed before the role loads a missing table again.

It does not happen on every fresh host. Loading a ruleset that had been checked
with `nft -c` moments before got through, while loading it after removing the
`nf_conntrack` module did not. Presumably the check also turns tracking on for a
moment, and a packet seen then is enough.

In a container, flushing the tables and then running `conntrack --flush` has the
same effect as removing the module.

Checked 2027-01-01 on Debian 13.8 and, for the SSH connection, Ubuntu 26.04.1.
The container was checked 2027-01-02.

## Timers can fire up to a minute late

systemd groups timers to save wakeups, and `AccuracySec` allows a delay of up to
one minute by default. A deadman set to 45 seconds fired after 83, on both
platforms at the same moment. The role therefore sets `AccuracySec=100ms`.

Checked 2027-01-02 in containers with systemd 257 and 259.
