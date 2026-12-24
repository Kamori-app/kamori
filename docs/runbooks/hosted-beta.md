# Hosted beta bootstrap and deployment

This runbook keeps `KAMORI_REGISTRATION_ENABLED=false` until infrastructure,
recovery, alerting, and application checks have all passed. It assumes the
Pulumi `production` stack from [`infra`](../../infra/README.md).

## 1. Supply external object-storage identities

Verify that `kamori-production-primary` and `kamori-production-postgres` are
private. The Pulumi stack deliberately has no account-wide Backblaze key, so an
operator creates two bucket-scoped keys once:

1. `kamori-production-postgres`: only `kamori-production-postgres`, Read and
   Write, S3 bucket listing enabled.
2. `kamori-production-replication`: only `kamori-production-primary`, Read
   Only, S3 bucket listing enabled.

Enter their `keyID` and one-time `applicationKey` values with the four hidden
`pulumi config set --secret` commands in `SECRETS.md`. Never copy these values
to a host or GitHub. Pulumi installs them only on DB and ops respectively.

Configure `kamori:alertmanagerWebhookUrl` using the separate hidden command in
`SECRETS.md` when the operator-owned HTTPS receiver is ready. Until then the
stack remains deployable for recovery, but Alertmanager deliberately uses a
no-delivery placeholder and the monitoring release gate is not satisfied.

## 2. Replace and protect the empty hosts

The first rollout is deliberately split into three protected infrastructure
updates:

1. With `hostProvisioningPhase=retire`, run `Hosted infrastructure / preview`,
   confirm that only host/volume protections change, then run `up`. This phase
   deliberately ignores changed immutable `userData`. It may create the
   dedicated configuration identity in Pulumi state, but skips host delivery:
   existing machines cannot trust that identity until the `replace` phase
   installs its public half.
2. Set `hostProvisioningPhase=replace`, preview the expected replacement of
   four VMs, two load-balancer targets, and the PostgreSQL volume attachment.
   The PostgreSQL data volume and stable ops public IP must remain unchanged.
   Then run `up`.
3. Set `hostProvisioningPhase=protect`, preview protection-only changes and run
   `up` again. Routine protected updates continue to ignore bootstrap
   `userData`; mutable files are applied through the restricted configuration
   channel. Only a future explicit `replace` phase may adopt changed bootstrap
   input by replacing a VM.

The `replace` update creates the immutable machine baseline with cloud-init,
then the same infrastructure job applies encrypted role configuration through
a separate forced-command identity. Pulumi generates PostgreSQL PKI, complete
matching SSH host keypairs and finite-lived certificates, the configuration
and deploy identities, jobs/backup/Grafana secrets, a
stable ops public IPv4, role-specific firewalls, and the private-network egress
route. App and database nodes receive no public IP addresses. `ops` provides
NAT and is the only SSH bastion. The private-host egress service configures the
default route and Hetzner's two recursive DNS resolvers before any package
installation, because the private-only interface receives no resolver through
DHCP. The route and resolver are also declared in a Netplan overlay and a local
systemd timer reconciles them every minute after networkd changes. Every
approved changed host configuration regenerates the Netplan backend, reloads
networkd, restarts the private egress service, and reconstructs the ops NAT
rules. The installer records the role archive's SHA-256 fingerprint only after
activation succeeds. Host delivery sends the same already-materialized archive
twice: after a first pass atomically updates the installer, the second pass
executes its new lightweight reconciliation path. An unchanged later `up`
still reconciles container-storage invariants while skipping service restarts,
package installation, container pulls, and database bootstrap. Role files are
replaced through same-directory atomic renames, so a configuration update
cannot truncate the installer that is currently running.
Release registry login and immutable image pulls use bounded retries, but still
fail closed after five attempts.

If only private-host egress is broken, run `Hosted infrastructure` with the
`repair-egress` command. This is a restricted recovery path, not a Pulumi
preview or update: it reconstructs ops NAT first and then restarts the
route/resolver service and timer on the database and two app nodes. The configuration SSH
identity accepts only the exact role-bound command, and sudo permits only the
root-owned repair entrypoint. The action cannot open a shell, pull containers,
apply the encrypted host archive, bootstrap PostgreSQL, run pgBackRest, or
probe an application endpoint. It is idempotent after the `replace` phase and
is deliberately rejected during `retire`.

Host delivery retries SSH status `255` only when the recorded error describes
a connection failure from a newly created or temporarily unreachable machine.
Authentication, private-key, and pinned-host-key failures stop immediately;
retries cannot repair those configuration errors. If a command reached a host
and failed, the workflow likewise stops instead of rerunning database or
container work. Every accepted archive restores the `deploy` home and SSH
directory ownership/modes before the fingerprint no-op decision and again
after changed files are installed. PostgreSQL runs
`stanza-create` and `pgbackrest check` on a new host or whenever the rendered
backup configuration fingerprint changes.
Unchanged routine infrastructure updates skip that blocking repository check;
the scheduled backup job remains responsible for ongoing archive checks and
operator heartbeats.

The protected database volume is controlled by `databaseVolumeSizeGB`, with a
production floor of 100 GB. A reviewed increase modifies the Hetzner block
device in place; database bootstrap then runs idempotent online ext4 expansion
before it starts PostgreSQL. Never approve a preview that replaces or deletes
this volume.

The SSH bootstrap creates the ephemeral `/run/sshd` runtime directory before
running `sshd -t`. Ubuntu normally creates that directory through the
`RuntimeDirectory=sshd` service setting, but the explicit validation runs
before the socket-activated service has started for the first time. Raw host
key material is staged outside `/etc/ssh` and installed by `runcmd`, after
cloud-init's standard `cc_ssh` module, so image key regeneration cannot replace
the Pulumi-managed private key. The finite-lived certificate is added later
through the trusted configuration channel. The bootstrap
then stops any image-started SSH daemon before restarting the configured socket,
which prevents a process from retaining the replaced key in memory.

No operator copies files, edits `/etc/kamori`, runs bootstrap scripts, installs
a self-hosted runner, learns host keys from the network, or supplies a local PKI
path. If first boot fails, use the authenticated Hetzner Console and inspect
`/var/log/cloud-init-output.log`; do not expose port `22` or patch the machine.
Correct cloud-init and replace the empty node instead.

The first configuration connection pins the raw host keys exported by Pulumi
and explicitly requests `ssh-ed25519`; it never trusts a key learned from the
network. The role archive is read from encrypted Pulumi state, bounded to 8 MiB,
checked for path traversal and special files, and accepted only when its role
matches `/etc/kamori/node-role`. Subsequent release deployments trust the SSH
host CA. Configuration transfer is provisioning, not an availability probe.

Public TLS remains separate: Pulumi manages Porkbun records and ACME
delegations, while Hetzner issues, attaches, and renews the load-balancer
certificate. Caddy listens only on private `:8080`. There is no certificate ID,
certificate upload, or renewal workflow.

## 3. Connect GitHub deployment and release containers

After the `replace` update, transfer only the generated deploy private key and
public host CA into the protected GitHub `production` Environment, and transfer
the stable ops IPv4 as a variable. Use the exact `pulumi stack output | gh`
commands in `SECRETS.md`. App private addresses remain `10.42.0.11` and
`10.42.0.12`.

The `Deploy cloud server` workflow is intentionally three separate, manually
approved actions. First run `publish` for the selected Git ref. Then run
`deploy-app-1` against that same ref, enabling `run_migrations` only for
backward-compatible expand migrations. The dedicated external monitoring
service and an operator evaluate the canary. Only after that evidence is green
run `deploy-app-2` against the same ref with migrations disabled. Each deploy
resolves the already-published tag back to immutable GHCR digests; it never
silently rebuilds a promoted release. The deployment identity cannot open an
ops shell and app sudo is limited to fixed root-owned entrypoints installed by
the infrastructure configuration phase.

The workflow rejects `run_migrations` for `deploy-app-2`. To roll back one
application node, dispatch the workflow from the older Git commit whose four
images were already published, select only that node, and leave migrations
disabled. Database migrations are expand-only and are not reversed by an
application rollback; a release is promotable only while both the previous and
new application versions can use the expanded schema.

Infrastructure and release deployment workflows perform no application
endpoint, readiness, or uptime probe. CI acceptance tests wait only for their
own disposable local stack; they never inspect the hosted service. Container
health checks coordinate runtime dependencies, Hetzner load-balancer checks own
backend routing, and the dedicated monitoring service owns public availability
and alerting.

Grafana binds only to ops localhost. An operator may view it through a local SSH
tunnel using the break-glass operator key; this is observation, not
provisioning. Valkey remains deliberately ephemeral and single-node.

App and ops containers use explicit bounded local logging. A daily systemd
timer removes only images unused by every container and older than fourteen
days; it never prunes volumes, containers, or networks. Journald is capped at
512 MiB and reserves 2 GB of root-filesystem free space. Docker and journald
configuration changes are fingerprinted, validated, and activated only when
their content changes. Ops containers are recreated after an accepted host
configuration so atomically replaced bind-mounted configuration and secret
files cannot leave a running container attached to an old inode. Prometheus
retains at most 30 days or 5 GB of TSDB data, whichever bound is reached first.
The installer compares database-specific inputs before replacing files, so
these container-host changes do not restart PostgreSQL.

## 4. Create the first operator

Run `cloud-server admin-bootstrap <username>` only in a trusted terminal on an
app host. Immediately add the printed TOTP seed to the operator authenticator,
enroll a passkey at `admin.kamori.oddbench.org`, and clear the terminal. The browser
presents the available providers and the operator chooses a password manager,
platform passkey, physical security key, or another WebAuthn authenticator.
Kamori does not force an authenticator attachment or request vendor attestation;
the registration ceremony still requires WebAuthn user verification.

Sign in and give the enrolled passkey a recognizable name. A second passkey
from an independent authenticator or provider is recommended for recovery, but
it is optional and does not block opening registration. Two credentials stored
only in the same synchronized vault are not operationally independent. Passkey
renames are audited, names are unique per operator, and the final passkey cannot
be removed. Operator sessions live only in browser memory for 15 minutes; every
mutation requires a fresh passkey assertion, TOTP, reason, and exact
confirmation.

### When an operator sign-in alert fires

`/metrics` counts refused sign-ins and reauthentications without names or
addresses. Two alerts read the count:

- `KamoriOperatorPasskeyWithoutCode` (critical): a right passkey came with a
  refused code at least 5 times in 15 minutes, or 20 times in a day. Either an
  operator mistypes or repeats codes or their authenticator's clock is wrong, or
  somebody has the passkey.
  1. Find `operator_code_refused` in the console's audit log: it names the
     operator, the id of the passkey, the IP address and the user agent. Ask the
     operator over another channel. If nobody can sign in, read the log as root
     on the PostgreSQL primary (break-glass key):

     ```bash
     runuser -u postgres -- psql --dbname=kamori --command \
       "SELECT log.created_at, admin.username, log.target_id AS passkey, log.ip_address, log.user_agent
        FROM admin_audit_log log JOIN admin_users admin ON admin.id = log.actor_admin_user_id
        WHERE log.event_kind = 'operator_code_refused' ORDER BY log.created_at DESC LIMIT 20"
     ```
  2. If it was not the operator, sign in with their other passkey and remove the
     one the log names. This also ends all their sessions. Five wrong codes
     block only the passkey they came with, for 15 minutes.
  3. If the stolen passkey is the only one, suspend the operator as root on the
     PostgreSQL primary. It must print `UPDATE 1`; sign-in and open sessions
     then stop working at once:

     ```bash
     runuser -u postgres -- psql --dbname=kamori --command \
       "UPDATE admin_users SET status = 'suspended' WHERE username = '<username>'"
     ```

     Then enroll a new operator with `admin-bootstrap` (section 4). It needs
     another name: the suspended one is refused.
- `KamoriOperatorSignInGuessing` (warning): more than 100 refusals without a
  passkey in 15 minutes. Nobody signs in or learns anything this way, and one
  address gets 30 requests a minute, so nothing has to be done at once. The
  server does not record who it was.

## 5. Release gates

- PostgreSQL WAL archiving and scheduled encrypted backups are configured.
- A PostgreSQL PITR restore and a B2-to-Hetzner blob restore have been timed
  and verified.
- The `postgres_backup`, `blob_replication`, and `object_cleanup` heartbeats are
  current and green in the operator console.
- Both app targets independently pass readiness through the load balancer.
- Prometheus sees both app nodes and all four node exporters.
- Alertmanager delivers a synthetic critical alert and its resolved
  notification to a human-owned channel.
- Filesystem warning and critical alerts fire at 70 and 85 percent
  respectively.
- Quota alerts at account 80/95% and egress 10/14 TB are loaded.
- The dedicated external monitoring service checks API readiness, user web,
  operator console, DNS, and TLS from outside Hetzner, and its failure
  notifications reach a human. GitHub Actions is not used for uptime checks.
- Legal templates are reviewed and a real operator exists; until then public
  registration remains closed regardless of technical readiness.

Only after every gate is evidenced may an operator set the audited runtime
`registration_enabled` override to `true`. Deployment defaults remain closed.
