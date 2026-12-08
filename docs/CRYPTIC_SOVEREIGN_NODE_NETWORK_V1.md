# CRYPTIC Sovereign Node Network — Architecture v1

## Purpose

Build a local-first, multi-device compute and communications network with explicit node enrollment, health reporting, policy-controlled work allocation, independently verified receipts, and recoverable storage. GitHub coordinates source and release provenance; the local NEXUS gateway coordinates devices and jobs.

## Trust and authority

1. GitHub authenticated identity authorizes repository operations and release provenance. It does not itself grant a device network access.
2. A local mesh operator explicitly enrolls each device and issues a unique credential.
3. Each device signs heartbeat metadata with its per-device HMAC credential. Timestamp and one-use nonce prevent stale/replayed reports.
4. Revocation is immediate at the mesh gateway. Discovery is not enrollment.
5. Device capabilities are declarations, not permissions. A separate policy grants bounded scopes such as `compute.read`, `mining.worker`, `backup.client`, or `relay.client`.
6. No GitHub PAT, repository token, wallet seed, private key, or admin bearer token is installed on worker nodes.

## Enrollment and status workflow

```text
GITHUB REPOSITORY / SIGNED RELEASE
              |
        operator pulls code
              |
        local bootstrap
              |
      operator approves device
              |
       POST /v1/nodes/enroll
              |
    one-time per-device credential
              |
       OS secret-store injection
              |
    signed heartbeat every 60 sec
              |
      local NEXUS gateway verifies
              |
      ONLINE / STALE / REVOKED
              |
     append mesh.node.* event
              |
       alert / policy evaluation
              |
      bounded local verification
              |
     eligible work assignment only
```

Downloading or cloning a repository alone must never silently enroll or execute code on the device. The bootstrap step is explicit and reviewable. The agent reports platform, architecture, agent version, repository slug, checked-out Git commit, declared capabilities, and coarse health. Git clones report HEAD; ZIP archives must receive the exact commit SHA through NEXUS_SOFTWARE_REVISION because they have no .git directory. After `git pull`, the next heartbeat emits a `mesh.node.software_revision_changed` alert for local verification. It does not report GPS, Bluetooth, MAC, IP, microphone, camera, or user activity.

## Node roles

| Role | Responsibilities | Authority boundary |
|---|---|---|
| Gateway / coordinator | Enrollment, heartbeat, policy, alerts, job dispatch | No arbitrary shell execution |
| Compute worker | Executes allowlisted bounded tasks | Per-job scope and resource limits |
| Mining worker | Executes a declared consensus profile | Profile-specific verifier and receipt |
| Storage / backup | Encrypted snapshots, versioned backups, restore checks | Separate storage credential and retention policy |
| Router / relay | VPN, route and link health observations | Explicit operator-configured routes |
| Mobile node | Opportunistic compute, status, approved relay client | Battery/data caps and foreground/OS consent |


## Node role catalog

The declarative role catalog is configs/nexus-node-roles.v1.json. Roles include HOME_GATEWAY, BACKUP_STORAGE, COMPUTE_WORKER, MINING_WORKER, ROUTER_RELAY, MOBILE_NODE, MANAGEMENT_NODE, and CI_RUNNER. Every role currently has an empty permission_grants list. A role label is not a permission grant; assignments require an operator-approved inventory record, hardware/health checks, and a separate policy decision. New devices default to UNASSIGNED.

## Home and away network

- Home mode: private LAN discovery, gateway status, backup target, local worker dispatch, and router health.
- Away mode: WireGuard/Tailscale or another authenticated VPN overlay back to the home gateway. Do not expose the loopback mesh service directly to the public internet.
- Remote file access: prefer a VPN plus HTTPS/WebDAV/SFTP or a carefully scoped object/file service. SMB/NFS should remain LAN/VPN-only; HTTPFS is a mount/client mechanism, not a secure tunnel or a source of internet connectivity.
- Internet relay: a phone can provide a tethered uplink only when the carrier, Android policy, and router hardware support the selected tethering mode. A Bluetooth PAN interface can be a low-bandwidth link; it is not a transparent Wi-Fi extender by itself. OpenWrt must explicitly route/NAT/firewall the interface and enforce quotas.
- Wi-Fi relay/mesh: use supported OpenWrt radio/mesh modes, validated backhaul, channel planning, and routing. Do not assume Bluetooth RSSI can create a stable Wi-Fi path.

## Location and Bluetooth

GPS provides a device's own GNSS fix when enabled. Bluetooth proximity is a separate measurement. Multi-anchor BLE ranging requires known anchor locations, calibration, consent, and confidence/error bounds; a single RSSI reading is not a reliable triangulated location. Location must be opt-in, purpose-limited, encrypted, short-retention, and visible to the device owner. The v1 heartbeat schema intentionally excludes location and BLE identifiers.

## Backup and recovery

- Keep an encrypted local primary plus an independently located backup copy.
- Version snapshots, hash every artifact, verify restores, and keep credentials outside the backup repository.
- Do not count a snapshot as a backup until a restore test has passed.
- Use append-only receipts for backup/restore events and retain the last known-good release for rollback.

## Mining and proof path

`AUTHORIZED_JOB -> PROFILE_VALIDATION -> LANE_ASSIGNMENT -> COMPUTE -> COMPUTED_UNVERIFIED -> INDEPENDENT_REPLAY -> NODE_ACCEPTANCE -> APPEND_ONLY_LINEAGE -> ADAM_GATE`

A local worker report is not proof of upstream acceptance. Bitcoin SHA-256d/NCSV and CRYPTIC's other mining profiles remain separate. Minting remains a separate authorization and signing domain.

## Release/update path

A device may pull only a signed, versioned release manifest from an allowlisted repository. The local agent verifies the manifest signature, repository, commit, artifact digest, compatibility, and policy before staging. Health is reported before and after update. Promotion requires a successful local self-test; failure triggers rollback to the last known-good image. GitHub Actions dispatch is an alert/coordination event, not remote command execution.


## GitHub repository alert fan-out

The NEXUS Mesh Workflow dispatches a SHA-256-digested source event to the declared mesh repositories after CRYPTIC CI succeeds on main. Each receiver workflow validates the protocol, source repository, commit format, timestamp window, and canonical event digest, then archives a short-lived receipt artifact.

The source workflow requires the CRYPTIC repository secret NEXUS_MESH_TOKEN. Use a fine-grained token belonging to the authorized Azazeleous operator, restricted to the listed receiver repositories with the minimum repository-dispatch permission (Contents: write). Receiver workflows require the authenticated GitHub event sender to be Azazeleous. Do not put this token on devices. Without the secret, dispatch is skipped and local CI remains independent.

Repository dispatch is a GitHub control-plane alert only. It does not enroll a local device, run a command on a device, or prove that the receiver has processed the event. Local devices report their checked-out revision through their own signed heartbeat; the local gateway emits mesh.node.software_revision_changed for local verification.

## v1 implemented scope

- CRYPTIC Neutronality registry: explicit operator enrollment, encrypted-at-rest per-node credential, HMAC heartbeat, replay nonce, 180-second liveness window, inventory, revocation, append-only state events, aggregate public alert counts, and a local reconciliation receipt service.
- The-Mint node agent: explicit enrollment CLI, minimal metadata, signed heartbeat, once/periodic operation, HTTPS enforcement off-loopback.
- Accessibility screen: node counts and health states in status schema 1.1.
- Not yet implemented: signed release-manifest verifier, job dispatch worker transport, VPN deployment, OpenWrt config changes, HTTPFS mounts, BLE/GPS adapters, or production backup provisioning.


## Self-hosted CI runner policy

If a repository cannot allocate a GitHub-hosted runner, a dedicated CI_RUNNER node may be used only after explicit GitHub Actions runner registration. Use an ephemeral VM/container, restrict the runner group to the intended repository and trusted branches, disable fork PR execution, do not expose node-admin or wallet secrets, and destroy the runner environment after each job. Never register a persistent home gateway, backup server, or mining worker as a general-purpose runner for untrusted PR code. Runner registration tokens are short-lived and must never be committed.
