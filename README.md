# Ansible Role: nftables

Installs nftables and manages one persistent ruleset table on a Debian or Ubuntu
host.

The role owns a single table (`inet filter` by default) and the persistence
mechanism, nothing else. It never emits `flush ruleset`, so tables belonging to
Docker, libvirt, fail2ban or CrowdSec are left alone. Beyond a small, safe base
ruleset — connection tracking, loopback, anti-spoofing, correct ICMP/ICMPv6,
and an allow list of ports — everything is supplied by the operator as include
fragments or a complete replacement ruleset. It is not a firewall DSL.

Applying a drop policy over the same SSH connection you are using is how hosts
get lost, so the role arms a deadman switch before it applies anything and
disarms it only after it has confirmed the host is still reachable.

## Requirements

The role must run with `become: true`. `nft -c -f`, used to validate the
generated ruleset before it is installed, requires root and fails with
`cache initialization failed: Operation not permitted` as an ordinary user.

Debian 13 (trixie) and Ubuntu 26.04 (resolute) are supported. Package, service,
binary and path names all come from the platform file in `vars/`; supporting
another distribution is a matter of adding a vars file, not editing tasks.

No other firewall manager may own the host. The role refuses to run if `ufw` or
`firewalld` is enabled or active, and it will not disable them for you. Ubuntu
installs `ufw` and enables its unit while the firewall itself is off, so `ufw`
is ignored when `/etc/ufw/ufw.conf` says `ENABLED=no`.

Out-of-band changes made with `nft` directly are **not** detected. File state is
the source of truth, and the kernel's normalised output can never be diffed
reliably against the input text. Such changes survive until the next reload. The
one exception is the managed table itself: if it is missing, the role loads it
again.

## Role Variables

### Platform

```yaml
nftables_package: nftables
```

Name of the package providing nftables. Resolved from the platform vars file,
so it only needs setting when packaging differs from Debian's.

```yaml
nftables_service: nftables
```

Name of the systemd unit that loads the ruleset at boot. This unit **is** the
persistence mechanism; the role deliberately does not use
`netfilter-persistent` or `iptables-persistent`.

```yaml
nftables_nft_bin: /usr/sbin/nft
```

Absolute path to the `nft` binary. Used for the `validate` hook on the
generated config and for the deadman switch. Note that `/usr/sbin` is not on a
non-root user's `PATH` on Debian, which is why this is an absolute path rather
than a bare command name.

```yaml
nftables_conf_path: /etc/nftables.conf
```

Path to the ruleset the service loads. The role rewrites this file wholesale;
anything you put there by hand is lost on the next converge.

```yaml
nftables_include_dir: /etc/nftables.d
```

Directory holding operator-supplied fragments, created `0750 root:root`. The
generated ruleset includes `<dir>/*.nft` from inside the input chain. A glob
that matches nothing is not an error, so an empty directory is fine.

### Table identity

```yaml
nftables_table_family: inet
```

Address family of the managed table. `inet` covers IPv4 and IPv6 in one table
and is what the shipped ruleset assumes; only genuinely family-specific rules
drop to `ip` or `ip6`.

```yaml
nftables_table_name: filter
```

Name of the managed table. Together with the family this is the role's entire
territory: the generated file declares, deletes and recreates exactly this
table and touches no other.

```yaml
nftables_hook_priority: -10
```

Priority for all chains the role creates. Set explicitly rather than left to
`filter` (0), because **iptables-nft rules land at priority 0** and the relative
ordering of equal-priority chains in different families is not something to
depend on. A lower number runs earlier.

### Policy

```yaml
nftables_input_policy: drop
```

Chain policy for inbound traffic. This is the backstop behind the explicit
log-and-drop rule at the end of the chain, not the primary mechanism — a chain
policy cannot log, which is why both exist.

```yaml
nftables_output_policy: accept
```

Chain policy for outbound traffic. **It defaults to `accept` deliberately.**
Egress filtering on a general-purpose server is a permanent debugging tax — every
new package repository, mail relay, NTP source and monitoring endpoint becomes a
firewall change — in exchange for very little security benefit against an
attacker who already has code execution on the box. Set it to `drop` only if you
are prepared to maintain the allow list, which you will have to supply yourself
as a replacement ruleset: fragments only reach the input chain. The shipped output
chain accepts nothing but loopback and replies, so `drop` also blocks the neighbour
discovery this host sends, and with it all IPv6.
Do not start with `drop` on a host that has no firewall yet: its kernel does not
track the SSH connection Ansible is using, so the replies are dropped and the run
hangs. Apply the role once with `accept` first.

```yaml
nftables_manage_forward: false
```

Whether to create a `forward` chain at all. Left `false`, the forward hook is
never registered, which matters: a forward chain with `policy drop` in the
managed table silently **breaks VM bridging and container networking** on a host
whose operator only asked for an input firewall. Turn it on only when this host
actually routes traffic.

```yaml
nftables_forward_policy: drop
```

Chain policy for forwarded traffic. Only has an effect when
`nftables_manage_forward` is `true`.

### Base ruleset toggles

```yaml
nftables_ct_invalid_drop: true
```

Drops packets that conntrack marks `invalid` — out-of-window segments, replies
to flows that no longer exist. Occasionally implicated in asymmetric-routing
oddities, hence the toggle.

```yaml
nftables_allow_icmp: true
```

Emits the ICMP and ICMPv6 rules. **Leave this on unless you know exactly what you
are doing.** Blanket-dropping ICMPv6 kills neighbour discovery, router
solicitation and advertisement, and MLD, which takes IPv6 down entirely; dropping
`packet-too-big` breaks path MTU discovery on both families, producing the
classic "connects fine, then hangs on a large transfer" failure. What is accepted
is narrow: neighbour discovery sent on the same link (hop limit 255), MLD from
link-local sources only, the error types, and rate-limited echo requests.

```yaml
nftables_counters: true
```

Attaches a counter to every rule. Cheap, and the difference between diagnosing a
blocked service in thirty seconds and guessing. **Counters reset on every reload**,
so a converge zeroes them — read them relative to the last run, not as totals
since boot.

At the end of the input chain, the counter on the log rule shows how many packets
were logged and the one on the drop rule shows how many were dropped. The
difference is what `nftables_log_rate` kept out of the log.

```yaml
nftables_log_dropped: true
```

Emits a rate-limited `log` rule immediately before the final drop, so denied
traffic is visible in the kernel log (`journalctl -k`). Without it, a chain
policy drops silently.

```yaml
nftables_log_prefix: "nft-in-drop: "
```

String prefixed to each logged packet. Keep the trailing space; the kernel does
not add one, and `grep` for this prefix is how you will find these entries.

```yaml
nftables_log_rate: 5/minute
```

Rate limit applied to the log rule. A drop policy on an internet-facing host
matches constantly, and an unlimited log rule is a denial of service against
your own disk.

### User content

```yaml
nftables_input_allow_tcp: [22]
```

Inbound TCP ports to accept. Each entry is either a bare port number or a mapping
with `port` (required, may be a range string such as `"9000-9010"`), `saddr`
(optional, a single address/prefix or a list, rendered as an anonymous set) and
`comment` (optional, attached to the rule and visible in `nft list ruleset`).
Mixed v4 and v6 sources in one entry are split into separate rules automatically.
An empty `saddr` fails the role before it changes anything: omit `saddr` to accept
any source, or drop the entry to keep the port closed.
**The default keeps port 22 open**; emptying this list on a host you reach over
SSH is how you find out whether the deadman switch works.

```yaml
nftables_input_allow_udp: []
```

Inbound UDP ports to accept, in exactly the same shape as the TCP list.

```yaml
nftables_sets: {}
```

Named sets to define in the managed table, as a mapping of set name to a
definition with `type`, optional `flags` (for example `interval` for
prefixes), optional `timeout`, and optional `elements`. Named sets are what let
you maintain a dynamic allow list out of band — `nft add element inet filter
allowed { 203.0.113.4 }` takes effect immediately without a reload and without
Ansible — while the set itself stays declared in code. Note that elements added
out of band are lost on the next converge, since the table is recreated.

```yaml
nftables_fragments: {}
```

Mapping of filename to content, rendered into `nftables_include_dir`. Keys must
be bare filenames ending in `.nft`; the role asserts this. Fragments are
included **from inside the input chain**, after the base rules and before the
port allow list, so their content is input-chain rules, not table-level
declarations. Include order is lexicographic, so use the `NN-name.nft`
convention (`10-admins.nft`, `20-monitoring.nft`) to make ordering explicit.

```yaml
nftables_purge_unmanaged_fragments: true
```

Removes any `*.nft` in the include directory that is not in
`nftables_fragments`. **This matters more than it looks.** Without it, deleting a
key from `nftables_fragments` leaves the file on disk, where the glob keeps
including it forever — a rule you believe you removed continues to be enforced.
Set it to `false` only if something else legitimately drops files into that
directory.

```yaml
nftables_ruleset_template: nftables.conf.j2
```

Template used to generate the ruleset. To replace the shipped ruleset wholesale,
put your own template in the calling playbook's `templates/` directory and set
this variable to its filename. Do not call it `nftables.conf.j2`: Ansible
searches the role's own `templates/` first, so the shipped template would win.
Mutually exclusive with `nftables_ruleset_src`.

```yaml
nftables_ruleset_src: ~
```

Path to a literal ruleset file to install verbatim instead of rendering a
template — no Jinja, no base rules, your file is the whole ruleset. It is still
validated with `nft -c -f` before installation, and it is on you to include the
delete-then-create idiom (see below) rather than `flush ruleset`. It has to
define the managed table, or the role reloads it on every run. Mutually
exclusive with `nftables_ruleset_template`; setting both is an assertion error.

### Safety

```yaml
nftables_deadman_enabled: true
```

Arms a transient systemd timer before the ruleset is applied, which deletes the
managed table if it is not disarmed in time. `nft` has no confirm-or-revert
equivalent of `iptables-apply`, and a drop policy applied over the connection
carrying the play will lock you out permanently without one. The timer is scoped
to `delete table <family> <name>`, so the worst it can do is remove this role's
own work. Disable it for CI, or where console access is guaranteed.

```yaml
nftables_deadman_delay: 180
```

Seconds before the deadman fires. It must comfortably exceed the time between
applying the ruleset and confirming the connection, which the role allows up to
60 seconds for. If a converge does lock you out, connectivity returns about this
long after the ruleset was applied.

```yaml
nftables_conflicting_services: [ufw, firewalld]
```

Services treated as competing firewall managers. Any one of them that is enabled
or active on the host is a conflict. `ufw` is ignored while its own configuration
says it is off.

```yaml
nftables_fail_on_conflict: true
```

Fail loudly when a conflicting firewall manager is found, which is the default
because the alternative — silently disabling another firewall manager, or
quietly layering a second ruleset on top of it — produces hosts that two roles
fight over. Set it to `false` to downgrade the failure to a warning when you
have deliberately chosen to coexist.

```yaml
nftables_manage_service: true
```

Whether the role enables, starts and reloads the service. Setting it to `false`
leaves the ruleset on disk and the service untouched, which is occasionally what
you want during image builds, in a chroot, or in a container where the ruleset
is loaded by other means.

```yaml
nftables_override_execstop: false
```

Ships a drop-in setting `ExecStop=/bin/true` for the service. **This is a real
trade-off, and the role does not pick for you.** Debian's shipped unit stops with
`nft flush ruleset`, which wipes the *entire* ruleset — every table on the host,
including Docker's and libvirt's, not just the managed one — leaving the machine
with no filtering at all. That happens on `systemctl stop`, on package removal,
and on any `restart` (which is why the handler reloads instead). With the
override, stopping or removing the unit leaves the rules loaded in the kernel,
which is safer but means an intentional stop does not do what "stop" suggests,
and the rules outlive the thing that is supposed to manage them. Pick the failure
mode you would rather debug.

## How the ruleset is applied

The generated file opens with the delete-then-create idiom:

```
table inet filter
delete table inet filter
table inet filter {
    ...
}
```

The bare `table` line creates the table if it is absent, so the `delete` cannot
fail on a fresh host, and the whole thing scopes the transaction to this table
alone. Because the file is self-contained in this way, the service is always
**reloaded, never restarted** — `ExecReload` is a plain `nft -f`, which neither
flushes the ruleset first nor duplicates rules on a second application.

Ordering during a converge is deliberate: fragments are written before the main
config, because `nft -c -f` parses the `include` at validation time; the deadman
is armed before the service is started or reloaded; handlers are flushed inside
that window rather than at the end of the play; and the timer is disarmed only
after `wait_for_connection` confirms the host answered.

If a run is cut off before that, the timer removes the table and leaves the host
unfiltered. Run the role again to load it.

## Dependencies

None.

## Example Playbook

```yaml
- hosts: servers
  become: true
  roles:
    - role: klemens-starybrat.nftables
      vars:
        nftables_input_allow_tcp:
          - 22
          - port: 443
            comment: https
          - port: 5432
            saddr:
              - 10.0.0.0/8
              - "2001:db8::/32"
            comment: postgres, internal only
        nftables_input_allow_udp:
          - port: 51820
            comment: wireguard
        nftables_sets:
          admins:
            type: ipv4_addr
            flags: interval
            elements:
              - 10.0.0.0/8
        nftables_fragments:
          10-admins.nft: |
            ip saddr @admins tcp dport 9443 counter accept comment "admin console"
```

## Testing

The Molecule scenarios run the role on Debian 13 and Ubuntu 26.04 in Docker
containers with systemd. They need Docker, an SSH client and rsync:

```sh
pip install -r https://raw.githubusercontent.com/klemens-starybrat/ansible-role-ci/main/requirements.txt
molecule test --all                 # everything
molecule test -s guards             # one scenario
```

GitHub Actions runs them for every pull request, using the workflow from
[ansible-role-ci](https://github.com/klemens-starybrat/ansible-role-ci).

| Scenario | What it covers |
| --- | --- |
| `default` | Fresh install, the base ruleset, traffic, IPv6 neighbour discovery, other tables, reloads, check mode, restart |
| `custom` | Ports, sources, sets, fragments, policies, the forward chain and the `ExecStop` override, then taking them back |
| `replacement` | `nftables_ruleset_src` and a custom `nftables_ruleset_template` |
| `unmanaged` | `nftables_manage_service: false` |
| `guards` | Everything the role refuses, and that a refusal changes nothing |
| `deadman` | A leftover timer, a missing table and a real lockout |

The containers are privileged, because systemd and nft need it. Each has its own
network namespace, so the rulesets do not affect the host.

Containers use the kernel of the host they run on, and restarting one is not a
real boot. Before a release, also apply the role to a VM of each platform and
reboot it.

## License

MIT

## Author Information

This role was created in 2026 by [Klemens Starybrat](https://github.com/klemens-starybrat)
