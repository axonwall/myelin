# Myelin Hardware Compatibility List (HCL) Matrix

This matrix tracks **tested** (automated CI / virtualized / fixture-verified) versus **Unverified** (bare-metal pending) hardware classes for Myelin provisioning, `StorageGraph` partitioning, UEFI/PXE boot, and A/B `kexec` lifecycle operations.

> Rows marked **Unverified** MUST NOT be treated as production-certified until validated on physical hardware with signed presets, wipe/encryption checks, and rollback tests.

## 1. Network Interface Cards (NICs)

| Class / Chipset | Driver | Speed | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| QEMU VirtIO-net (`1af4:1000` / `1af4:1041`) | `virtio_net` | 1–10 Gbps (virtual) | **Tested (VM/CI)** | Validated in QEMU/OVMF smoke tests and `live-init` link-up checks (`IFF_UP`). |
| Intel I225-V / I226-V / I226-LM | `igc` | 2.5 GbE | **Unverified** | Bare-metal link detection, MAC cloning, and `kexec` carrier recovery pending. |
| Intel I210 / I211 / I350 | `igb` | 1 GbE | **Unverified** | Bare-metal PXE/HTTPBoot and `kexec` re-init pending. |
| Intel X550 / X540 | `ixgbe` | 10 GbE | **Unverified** | Bare-metal SR-IOV warm-boot gating and firmware reset path pending. |
| Intel X710 / XXV710 / E810 | `i40e` / `ice` | 10–100 GbE | **Unverified** | DDP/firmware aux-power cold-boot classification pending. |
| Mellanox / NVIDIA ConnectX-5 / ConnectX-6 | `mlx5_core` | 25–100 GbE | **Unverified** | `kexec` driver safety and RDMA/SR-IOV interaction pending. |
| Realtek RTL8125 / RTL8168 | `r8169` / `r8125` | 1–2.5 GbE | **Unverified** | Out-of-tree vs in-tree firmware loading under minimal UKI initramfs pending. |
| Broadcom NetXtreme (`bnxt_en`) | `bnxt_en` | 10–100 GbE | **Unverified** | Bare-metal link-up and PXE boot pending. |

## 2. Storage Controllers & Block Devices

| Class / Controller | Device Path Pattern | Status | Notes |
| :--- | :--- | :--- | :--- |
| Linux Loopback Image (`losetup`) | `/dev/loop*` | **Tested (CI)** | Pure-Go GPT/FAT32 dual-ESP and `sfdisk` apply path unit/integration tested. |
| QEMU VirtIO-blk | `/dev/vd*` | **Tested (VM/CI)** | Covered by `testdata/` probe fixtures and `uki-dual-esp` / `ab` / `zfs-zbm` plan compilation. |
| Generic NVMe (PCIe Gen3/Gen4) | `/dev/nvme*n*` | **Unverified** | Partition suffixing (`pN`) unit-tested; physical power-loss and TPM2+LUKS2 unlock pending. |
| SATA AHCI (Intel/AMD chipset) | `/dev/sd*` | **Unverified** | Bare-metal TRIM, GPT backup header recovery, and ESP boot entry registration pending. |
| Enterprise SAS / HBA (Broadcom/LSI `mpt3sas`) | `/dev/sd*` | **Unverified** | Multipath and controller `kexec` quiescing pending. |
| Hardware RAID Controllers (`megaraid_sas`, `smartpqi`) | `/dev/sd*` | **Unverified** | HBA/IT-mode recommended for ZFS; RAID-backed SMART/wipe safety pending. |
| eMMC / SD Host Controllers | `/dev/mmcblk*` | **Unverified** | Boot partition handling and endurance tuning pending. |

## 3. UEFI Firmware, Secure Boot & TPM 2.0

| Platform / Feature | Status | Notes |
| :--- | :--- | :--- |
| QEMU OVMF (`x86_64`, unsigned / test-key) | **Tested (VM/CI)** | Validates GPT dual-ESP layout, FAT32 bootability, and `UKI` staging. |
| UEFI Secure Boot (Microsoft / Custom PK/KEK/db) | **Unverified** | PE/COFF Authenticode presence check implemented in `pkg/verify`; physical OEM enrollment pending. |
| TPM 2.0 PCR-sealed LUKS2 (`0+2+7`) | **Unverified** | `systemd-cryptenroll` command generation tested; physical PCR policy migration and warm-boot enforcement pending. |
| Consumer/Server UEFI (AMI / Insyde / Dell iDRAC / HPE iLO / Supermicro) | **Unverified** | `efibootmgr` / `BootNext` persistence across cold and warm resets pending. |
| ARM64 UEFI (`aarch64` SBBR) | **Unverified** | `kexec_arm64.go` wired; bare-metal ARM64 boot and UKI testing pending. |

## 4. Network Boot (PXE / iPXE / HTTPBoot)

| Boot Flow | Status | Notes |
| :--- | :--- | :--- |
| Local ISO / USB Seed (`xorriso`, `/myelin-seed/*`) | **Tested (CI)** | Preset loading, `0600` secret staging, and Ed25519 detached signature verification unit-tested. |
| UEFI HTTPBoot (TLS, pinned CA) | **Unverified** | Target ZTP flow with signed presets; lab end-to-end validation pending. |
| iPXE Chainloading (IPv4 DHCP) | **Unverified** | Bare-metal NIC ROM compatibility pending. |
| Legacy BIOS PXE | **Unverified** | BIOS boot partition layout supported in partitioner; physical PXE validation pending. |
