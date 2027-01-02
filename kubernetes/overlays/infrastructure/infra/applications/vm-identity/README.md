# vm-identity

Signs the certificates of VMs cloned from a template, and keeps DNS records for all VMs and containers. The code, the API
and the design are in GitLab `homelab/vm-identity` (`signer/`). Here is only what runs it: the signer (`deployment.yaml`),
`vm-dns` (`vm-dns.yaml`), `host-cert-prune` (`host-prune.yaml`), `vm-cert-prune` (`vm-prune.yaml`) and `revocation-check`
(`revocation-check.yaml`), from the same image.

- `https://vm-identity.internal` is for the forwarder on hydrogen (garage: `pve/`) and nobody else. Traefik
  passes the TLS connection through, and the signer requires a certificate from `host-ca.crt` with a name in
  `config.json`.
- `host-ca.crt` is the servers' CA, the same file as `monitoring/ingest/host-ca.crt`. Change both together.
- `vm-ca.crt` is the CA of the VMs' own certificates, the same file as garage's `vault/terraform/configure/vm-ca.crt`. The
  signer renews a certificate from it only for the VM with the same UUID.
- Hydrogen's API is `pve.internal`, port 443 (OPNsense blocks 8006 from the cluster), with a certificate from IPA. It doesn't cover the address `REDACTED_IP`.
- `vm-dns` writes `<name>.vm.internal` into the DNSEndpoint `vms`, and `external-dns-ipa` puts it in IPA. That
  object isn't in git. Guests in the pools of `skip_pools` in `vm-dns.json` (CI's runners) get no record, and only
  addresses in `networks` are used.
- After a renewal, a VM or server has the signer revoke its old certificate. That needs release 1.0.11 or later
  of the image and of the forwarder on hydrogen, and the right to revoke in Vault's policy `vm-signer`.
- `host-cert-prune` runs every hour and leaves each server one valid certificate: it revokes the older ones in Vault once
  the server reports that it uses the newest. It never revokes the newest. If a server keeps using an older one for 2 days,
  or Vault or VictoriaMetrics doesn't answer, the Job fails and `KubeJobFailed` fires. The reason is in the log:
  `kubectl -n vm-identity logs -l app=host-cert-prune --tail=-1`. To stop it, set `suspend: true`. It needs a release of
  the image later than 1.0.6, and Vault's role `host-pruner`.
  Anything that can push to `log.internal`, also a VM, can forge that report. The most it achieves is that a
  server's older certificate is revoked before the server has switched to the newest.
- `vm-cert-prune` runs every 10 minutes and revokes the client certificates of VMs that were deleted in Proxmox. It needs a
  release of the image that has `vm_prune.py`, Vault's role `vm-pruner`, and `no_store = false` on the role of `vm-pki`:
  certificates from before that stay valid until they expire. `vm-prune.json` must have the same `forwarders` as `config.json`.
  If anything is in doubt it revokes nothing and the Job fails (`VmCertPruneFailing`). To stop it, set `suspend: true`.
  If more than `limit` VMs are gone at once (`VmCertPruneLimit`), look at its log. If they were really deleted:

  ```bash
  kubectl -n vm-identity create job vm-cert-prune-once --from=cronjob/vm-cert-prune --dry-run=client -o json |
    jq '.spec.template.spec.containers[0].args += ["--any-number"]' | kubectl create -f -
  ```

  A VM that is restored from a backup after that has a revoked certificate. In the VM,
  `rm /etc/vm-cert/cert.pem && systemctl start vm-cert` gets a new one.
- `revocation-check` tells Traefik which certificates were revoked, for every request to `log.internal`
  (`monitoring/ingest/log-core.yaml`). It has Vault's lists of `host-pki` and `vm-pki`, a few minutes old at most, and keeps
  the last ones while Vault is down. **While none of its pods is ready, no server can push logs or metrics.** To take it out
  of the way, remove `middlewares` from the route `log-core`. A server whose certificate was revoked by mistake needs a new
  one from garage. The signer checks hydrogen's certificate against the same lists.
- `ssh_lifetime_days` and `require_ssh_proof` in `config.json` go in **last and alone**: VMs with an older `vm-cert`, also new
  ones from an older image, get no certificates any more. The order, and how to see who still has one, is in the code's
  README, "In which order". To undo it, take both keys out again.
- Alerts: `monitoring/alerts/vm-identity.yaml`. `VmWithoutCertificate` is for running VMs that no certificate was issued to
  in 31 days. It leaves out servers that report a certificate of their own (`host_cert_not_after_seconds`), and in
  `vm-dns.json` the pools in `unwatched_pools` and the names in `unwatched`: VMs without the client, and servers that don't
  report theirs under their name in Proxmox (`ipa01`, and the NAS `vm-hppve-truenas-1`). Add a VM there if it needs none.
  It also fires for a VM that got its certificate before the signer had release 1.0.6, which doesn't know about it. In the
  VM, `rm /etc/vm-cert/cert.pem && systemctl start vm-cert` gets a new one.

## Setting it up

Vault's side comes first (garage: `./ctl tf vault --phase configure --op apply`), and the image must exist.

1. On hydrogen, make a user that can only read the guests' names and addresses, and its token. The last command prints the secret once:

   ```bash
   pveum role add VMIdentity --privs "VM.Audit VM.GuestAgent.Audit"
   pveum user add vm-identity@pve
   pveum acl modify /vms --users vm-identity@pve --roles VMIdentity
   pveum role add PoolAudit --privs Pool.Audit
   pveum acl modify /pool --users vm-identity@pve --roles PoolAudit
   pveum user token add vm-identity@pve signer --privsep 0
   ```

   `VM.GuestAgent.Audit` is for `vm-dns`: it allows asking the guest agent, but not running commands or reading files with
   it. A container's addresses need only `VM.Audit`. Without `Pool.Audit` Proxmox doesn't say which pool a guest is in, and
   CI's runners get records too.

2. Store the token. Paste the secret at the empty prompt:

   ```bash
   read -rs v; printf %s "$v" | vault kv put -mount=k8s-infra vm-identity/proxmox id='vm-identity@pve!signer' token=-; unset v
   ```

3. In `deployment.yaml`, `vm-dns.yaml`, `host-prune.yaml`, `vm-prune.yaml` and `revocation-check.yaml`, set the image tag to
   one that exists. Renovate bumps all five from then on.
4. Commit and push, and check:

   ```bash
   flux get kustomization vm-identity
   kubectl -n vm-identity get certificate,externalsecret,pods
   # without a client certificate this must fail
   curl --cacert /etc/ipa/ca.crt https://vm-identity.internal/v1/identity
   # all names and addresses that vm-dns found, and one of them in DNS
   kubectl -n vm-identity get dnsendpoint vms -o yaml
   dig +short @REDACTED_IP <name>.vm.internal
   ```

## When a VM gets no certificate

`kubectl -n vm-identity logs deploy/vm-identity --all-pods` has a line for each request with the VM ID and the reason.

| Log | Cause |
|---|---|
| `pve.internal: SSLCertVerificationError` | hydrogen's certificate from IPA has expired, or it is Proxmox's own again |
| `Proxmox lists no guests` | the token has no rights on `/vms` |
| `Vault answered 403 to auth/kubernetes/login` | the role `vm-signer` in Vault, or the ClusterRoleBinding in `rbac.yaml` |
| `no_uuid` | the VM has no `smbios1: uuid=` in Proxmox. `qm set <vmid> --smbios1 uuid=$(uuidgen)` and a restart give it one |
| `uuid_mismatch` | the UUID was changed in Proxmox without a restart, or the VM has another VM's certificate |
| `certificate_refused` | its current certificate is from another CA or for another key. Without the file `/etc/vm-cert/cert.pem` it gets a new one |
| `host_refused`, `host_uuid_mismatch`, `host_revoked` | a server may not renew its certificate this way: deploy it from garage with a `VAULT_TOKEN` |
| `confirm_refused` | it asked to have an old certificate revoked, but the two aren't for the same name and its own UUID, the wrong one is newer, or another VM has the same UUID, such as a restored copy. Nothing was revoked |
| `ssh_proof_missing` | its `vm-cert` is too old for `require_ssh_proof`: put a newer one at `/usr/local/sbin/vm-cert` |
| `ssh_proof_refused` | it sent an SSH key to which it doesn't have the private one, or a signature for another request |
| `name_refused`, `duplicate_name` | rename the VM in Proxmox, then `systemctl start vm-cert` in it |
| `forwarder_revoked` | hydrogen uses a revoked certificate: `./ctl ansible pve` in garage with a `VAULT_TOKEN` |
| `no revocation list of host-pki yet` | the pod has just started, and Vault doesn't answer |
| `forwarder_refused` | a server with a valid certificate that isn't in `config.json` |

## When a VM has no DNS record

`kubectl -n vm-identity logs deploy/vm-dns` has a line for each change, and lists the running guests without an address.

| Log or sign | Cause |
|---|---|
| `without an address: {104: 'web01: Proxmox answered 500'}` | no guest agent in the VM, or it isn't enabled in Proxmox |
| `Proxmox answered 403` for every VM | the token has no `VM.GuestAgent.Audit` |
| not in the log at all | stopped, a template, in a skipped pool, or its name is unusable or used twice |
| in the DNSEndpoint, but not in DNS | `kubectl -n external-dns-ipa logs deploy/external-dns-ipa`. A record of that name that external-dns didn't make is left alone |
| resolves with `dig @REDACTED_IP`, but not on one machine | that machine asked too early and remembers the answer, for up to an hour: `resolvectl flush-caches` |

To stop it: set `replicas: 0`. The records stay as they are. To remove them all, also run
`kubectl -n vm-identity delete dnsendpoint vms`.

## The dashboard

Grafana's *Certificates* (`/d/certificates`) shows the certificates of servers and VMs, the services here and their
alerts. It isn't deployed by Flux. After a change to `dashboard/gen_certificates.py`:

```bash
cd dashboard && python3 gen_certificates.py && gcx resources push -p certificates.json
```
