# Seeded USB Presets (`myelin usb-seed`)

Myelin supports repeatable **pre-seeded installer USB/ISO images** so you can build one generic `myelin-axonwall-installer-amd64.iso` and stamp site-specific router or server presets (WAN/LAN IPs, cloned MACs, VRRP HA pairs, Hub URL, pinned CA certs, and rotating ZTP tokens) onto it in under a second — without ever committing secrets into YAML or rebuilding the Linux kernel.

## 1. Seed a Fresh Bootable ISO

```bash
myelin usb-seed \
  --base-iso myelin-axonwall-installer-amd64.iso \
  --out myelin-astro-hoffman-amd64.iso \
  --preset presets/astro-hoffman-primary.yaml \
  --preset presets/cosmo-hoffman-secondary-vrrp.yaml \
  --ca-cert /path/to/hub-ca.crt \
  --secret astro.ztp.token=/run/user/1000/astro.token \
  --default-preset astro-hoffman-primary
```

Flash the output ISO directly to a USB stick (`dd`, BalenaEtcher, Ventoy, etc.).

## 2. Update Presets or Rotate Tokens on an Existing USB Stick

When a USB stick is already flashed and mounted locally, inject updated presets or fresh ZTP tokens in place:

```bash
myelin usb-seed \
  --seed-dir /mnt/usb/myelin-seed \
  --preset presets/astro-hoffman-primary.yaml \
  --ca-cert /path/to/hub-ca.crt \
  --secret astro.ztp.token=/run/user/1000/new-astro.token
```

## 3. Preset Format (`kind: InstallPreset`)

Secrets are **never** placed inline in preset YAML (inline `ztpToken`, `passphrase`, `adminPassword`, `joinToken`, and `pairCode` are rejected). Reference secrets via `/run/myelin/<name>` — `myelin live-init` automatically copies files from `/myelin-seed/secrets/*` into `/run/myelin/*` with `0600` permissions in RAM on boot.

```yaml
apiVersion: myelin.axonwall.io/v1alpha1
kind: InstallPreset
metadata:
  id: astro-hoffman-primary
  title: "astro — Hoffman Bare-Metal Edge Router"
  default: true
promptConfirmDisk: true
promptVerifyNICLinks: true
plan:
  apiVersion: myelin.axonwall.io/v1alpha1
  kind: InstallPlan
  edition: edge-uki
  layout: uki-dual-esp
  wipePolicy: allow-wipe-existing
  identity:
    hostname: astro
  ukiHub:
    server: wss://10.46.49.2:2966/ws/satellite
    satelliteId: astro
    ztpTokenRef: /run/myelin/astro.ztp.token
    caCertFile: /run/myelin/ca.crt
  ukiNetwork:
    wanDevice: eth0
    wanAddress: dhcp
    wanCloneMac: "68:1d:ef:31:f4:21"
    lanDevice: eth1
    lanAddress: 10.46.49.1/24
    lanSecondary:
      - 10.46.49.3/24
    dhcpFallback:
      mode: hub-failover
      rangeStart: 10.46.49.150
      rangeEnd: 10.46.49.239
      gateway: 10.46.49.1
      dns: [10.46.49.2, 1.1.1.1]
      failoverAfterSec: 90
```

## 4. Unattended / Fleet Mode

For lab automation or QEMU OVMF CI, pass kernel parameters:

```text
myelin.autoinstall=astro-hoffman-primary myelin.disk=/dev/vda
```
