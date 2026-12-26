package apply

import (
	"fmt"
	"os"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
)

// BuildCidataFiles generates NoCloud meta-data, network-config, and user-data
// compatible with Axonwall's engine/cloudinit.go parser.
func BuildCidataFiles(m *manifest.ImageManifest, p *manifest.InstallPlan) ([]FAT32File, error) {
	hostname := "axonwall-edge"
	if p.Identity != nil && strings.TrimSpace(p.Identity.Hostname) != "" {
		hostname = strings.TrimSpace(p.Identity.Hostname)
	}
	satID := hostname
	if p.UkiHub != nil && strings.TrimSpace(p.UkiHub.SatelliteID) != "" {
		satID = strings.TrimSpace(p.UkiHub.SatelliteID)
	}

	meta := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", satID, hostname)
	netCfg := buildNetworkConfigYAML(p.UkiNetwork)
	userData, err := buildUserDataYAML(m, p, hostname, satID)
	if err != nil {
		return nil, err
	}
	return []FAT32File{
		{Path: "meta-data", Data: []byte(meta)},
		{Path: "network-config", Data: []byte(netCfg)},
		{Path: "user-data", Data: []byte(userData)},
	}, nil
}

func buildNetworkConfigYAML(netCfg *manifest.UkiNetworkCfg) string {
	var b strings.Builder
	b.WriteString("version: 2\nethernets:\n")
	if netCfg == nil {
		b.WriteString("  eth0:\n    dhcp4: true\n")
		return b.String()
	}
	wanDev := strings.TrimSpace(netCfg.WanDevice)
	if wanDev != "" {
		fmt.Fprintf(&b, "  %s:\n", wanDev)
		if netCfg.WanCloneMAC != "" {
			fmt.Fprintf(&b, "    macaddress: %q\n", netCfg.WanCloneMAC)
		}
		if netCfg.WanAddress == "" || strings.EqualFold(netCfg.WanAddress, "dhcp") {
			b.WriteString("    dhcp4: true\n")
		} else {
			fmt.Fprintf(&b, "    addresses: [%s]\n", netCfg.WanAddress)
			if netCfg.WanGateway != "" {
				fmt.Fprintf(&b, "    gateway4: %s\n", netCfg.WanGateway)
			}
		}
	}
	lanDev := strings.TrimSpace(netCfg.LanDevice)
	if lanDev != "" && netCfg.LanAddress != "" {
		fmt.Fprintf(&b, "  %s:\n    addresses:\n      - %s\n", lanDev, netCfg.LanAddress)
		for _, sec := range netCfg.LanSecondary {
			if strings.TrimSpace(sec) != "" {
				fmt.Fprintf(&b, "      - %s\n", strings.TrimSpace(sec))
			}
		}
	}
	return b.String()
}

func buildUserDataYAML(m *manifest.ImageManifest, p *manifest.InstallPlan, hostname, satID string) (string, error) {
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	fmt.Fprintf(&b, "hostname: %s\n", hostname)
	b.WriteString("axonwall:\n")
	fmt.Fprintf(&b, "  id: %s\n", satID)

	if p.UkiNetwork != nil && p.UkiNetwork.Standalone {
		b.WriteString("  standalone: true\n")
		if p.UkiNetwork.APIListen != "" {
			fmt.Fprintf(&b, "  api_listen: %q\n", p.UkiNetwork.APIListen)
		}
	} else if p.UkiHub != nil && strings.TrimSpace(p.UkiHub.Server) != "" {
		fmt.Fprintf(&b, "  hub: %q\n", strings.TrimSpace(p.UkiHub.Server))
	}

	writeVrrpSection(&b, p.UkiNetwork)
	writeDhcpFallbackSection(&b, p.UkiNetwork)
	writeInterfacesSection(&b, p.UkiNetwork)

	var caPEM string
	if p.UkiHub != nil {
		if strings.TrimSpace(p.UkiHub.CACertPEM) != "" {
			caPEM = strings.TrimSpace(p.UkiHub.CACertPEM)
		} else if strings.TrimSpace(p.UkiHub.CACertFile) != "" {
			raw, err := os.ReadFile(p.UkiHub.CACertFile)
			if err != nil {
				return "", fmt.Errorf("read CA cert %s: %w", p.UkiHub.CACertFile, err)
			}
			caPEM = strings.TrimSpace(string(raw))
		}
	}
	if caPEM != "" {
		b.WriteString("  ca_cert: |\n")
		for _, line := range strings.Split(caPEM, "\n") {
			fmt.Fprintf(&b, "    %s\n", line)
		}
	}

	if p.UkiHub != nil && strings.TrimSpace(p.UkiHub.ZtpTokenRef) != "" {
		tok, err := readSecretRef(p.UkiHub.ZtpTokenRef)
		if err != nil {
			if !os.IsNotExist(err) {
				return "", err
			}
			fmt.Fprintf(os.Stderr, "[NOTE] ZTP token ref %s not present; omitting /etc/axonwall/ztp.token from cidata\n", p.UkiHub.ZtpTokenRef)
		} else if tok != "" {
			b.WriteString("write_files:\n")
			b.WriteString("  - path: /etc/axonwall/ztp.token\n")
			b.WriteString("    permissions: \"0600\"\n")
			b.WriteString("    content: |\n")
			fmt.Fprintf(&b, "      %s\n", tok)
		}
	}
	_ = m
	return b.String(), nil
}

func writeInterfacesSection(b *strings.Builder, netCfg *manifest.UkiNetworkCfg) {
	if netCfg == nil {
		return
	}
	if netCfg.WanDevice == "" && netCfg.LanDevice == "" {
		return
	}
	b.WriteString("  interfaces:\n")
	if netCfg.WanDevice != "" && !netCfg.WanVrrpGated {
		addr := netCfg.WanAddress
		if addr == "" {
			addr = "dhcp"
		}
		fmt.Fprintf(b, "    - name: wan\n      device: %s\n      address: %s\n", netCfg.WanDevice, addr)
		if netCfg.WanGateway != "" {
			fmt.Fprintf(b, "      gateway: %s\n", netCfg.WanGateway)
		}
		if netCfg.WanCloneMAC != "" {
			fmt.Fprintf(b, "      mac: %q\n", netCfg.WanCloneMAC)
		}
	}
	if netCfg.LanDevice != "" && netCfg.LanAddress != "" {
		fmt.Fprintf(b, "    - name: lan\n      device: %s\n      address: %s\n", netCfg.LanDevice, netCfg.LanAddress)
		if len(netCfg.LanSecondary) > 0 {
			fmt.Fprintf(b, "      secondary_addresses: [%s]\n", strings.Join(netCfg.LanSecondary, ", "))
		}
	}
}

func writeVrrpSection(b *strings.Builder, netCfg *manifest.UkiNetworkCfg) {
	if netCfg == nil || netCfg.Vrrp == nil || !netCfg.Vrrp.Enabled {
		return
	}
	v := netCfg.Vrrp
	b.WriteString("  vrrp:\n")
	b.WriteString("    enabled: true\n")
	fmt.Fprintf(b, "    vrid: %d\n", v.VRID)
	fmt.Fprintf(b, "    interface: %s\n", v.Interface)
	fmt.Fprintf(b, "    priority: %d\n", v.Priority)
	if v.NoPreempt {
		b.WriteString("    nopreempt: true\n")
	}
	if v.AdvertIntSec > 0 {
		fmt.Fprintf(b, "    advert_int: %d\n", v.AdvertIntSec)
	}
	if v.GateWanOnMaster {
		b.WriteString("    gate_wan_on_master: true\n")
	}
	if len(v.VirtualIPs) > 0 {
		b.WriteString("    virtual_ips:\n")
		for _, vip := range v.VirtualIPs {
			fmt.Fprintf(b, "      - %s\n", vip)
		}
	}
}

func writeDhcpFallbackSection(b *strings.Builder, netCfg *manifest.UkiNetworkCfg) {
	if netCfg == nil || netCfg.DhcpFallback == nil || netCfg.DhcpFallback.Mode == "" || netCfg.DhcpFallback.Mode == "disabled" {
		return
	}
	d := netCfg.DhcpFallback
	b.WriteString("  dhcp_fallback:\n")
	fmt.Fprintf(b, "    mode: %s\n", d.Mode)
	if netCfg.LanDevice != "" {
		fmt.Fprintf(b, "    interface: %s\n", netCfg.LanDevice)
	}
	if d.RangeStart != "" {
		fmt.Fprintf(b, "    range_start: %s\n", d.RangeStart)
	}
	if d.RangeEnd != "" {
		fmt.Fprintf(b, "    range_end: %s\n", d.RangeEnd)
	}
	if d.Gateway != "" {
		fmt.Fprintf(b, "    gateway: %s\n", d.Gateway)
	}
	if len(d.DNS) > 0 {
		fmt.Fprintf(b, "    dns: %s\n", strings.Join(d.DNS, ","))
	}
	if d.FailoverAfterSec > 0 {
		fmt.Fprintf(b, "    failover_after_sec: %d\n", d.FailoverAfterSec)
	}
}

func readSecretRef(ref string) (string, error) {
	clean := strings.TrimSpace(ref)
	if clean == "" {
		return "", nil
	}
	if strings.HasPrefix(clean, "fd:") {
		return "", fmt.Errorf("fd: secret refs must be materialized to /run/myelin/* before cidata generation")
	}
	if !strings.HasPrefix(clean, "/run/myelin/") || strings.Contains(clean, "..") {
		return "", fmt.Errorf("unsafe secret ref %q", ref)
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return "", fmt.Errorf("read secret ref %s: %w", clean, err)
	}
	return strings.TrimSpace(string(raw)), nil
}
