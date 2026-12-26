package apply

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/axonwall/myelin/pkg/partitioner"
)

// RegisterUEFIBootEntries creates UEFI BootXXXX entries for installed Axonwall ESPs.
// Always non-fatal because /EFI/BOOT/BOOTX64.EFI is populated on every ESP for universal fallback.
func RegisterUEFIBootEntries(ctx context.Context, r Runner, diskSpec partitioner.DiskSpec, product string) []string {
	if _, err := os.Stat("/sys/firmware/efi/efivars"); err != nil {
		return []string{"UEFI efivars unavailable; relying on removable fallback /EFI/BOOT/BOOTX64.EFI"}
	}
	if _, err := exec.LookPath("efibootmgr"); err != nil {
		return []string{"efibootmgr not present; relying on removable fallback /EFI/BOOT/BOOTX64.EFI"}
	}
	var notes []string
	var espParts []partitioner.PartitionSpec
	for _, pt := range diskSpec.Partitions {
		if pt.Role == "esp" || pt.Role == "esp-standby" {
			espParts = append(espParts, pt)
		}
	}
	// Create standby B first so Slot A lands at the front of BootOrder.
	for i := len(espParts) - 1; i >= 0; i-- {
		pt := espParts[i]
		slot := "Slot A"
		if pt.Role == "esp-standby" {
			slot = "Slot B"
		}
		label := fmt.Sprintf("%s (%s)", strings.TrimSpace(product), slot)
		out, err := r.Run(ctx, "", "efibootmgr", "--create", "--disk", diskSpec.Path, "--part", strconv.Itoa(pt.Number), "--label", label, "--loader", `\EFI\BOOT\BOOTX64.EFI`)
		if err != nil {
			notes = append(notes, fmt.Sprintf("efibootmgr warning (%s): %v (%s)", label, err, out))
		}
	}
	return notes
}
