package plan

import (
	"slices"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
	"github.com/axonwall/myelin/pkg/probe"
	"github.com/axonwall/myelin/pkg/selective"
)

// ExecutionPlan is the deterministic, secret-redacted dry-run output of myelin plan.
type ExecutionPlan struct {
	APIVersion      string                    `json:"apiVersion"`
	Kind            string                    `json:"kind"`
	ManifestID      string                    `json:"manifestId"`
	Edition         string                    `json:"edition"`
	Layout          string                    `json:"layout"`
	Bootloader      string                    `json:"bootloader"`
	WipePolicy      string                    `json:"wipePolicy"`
	DryRun          bool                      `json:"dryRun"`
	StorageGraph    *partitioner.StorageGraph `json:"storageGraph"`
	SecretsRedacted bool                      `json:"secretsRedacted"`
}

// Build validates inputs, enforces wipe-guard/selective safety, and compiles an ExecutionPlan.
func Build(m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) (*ExecutionPlan, error) {
	if p.Edition != "" && p.Edition != m.Edition {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: plan edition %q does not match manifest edition %q", p.Edition, m.Edition)
	}
	if p.Layout != "custom" && !slices.Contains(m.SupportedLayouts, p.Layout) {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: layout %q is not in manifest supportedLayouts %v", p.Layout, m.SupportedLayouts)
	}
	if err := enforceWipePolicy(p, fix); err != nil {
		return nil, err
	}
	sg, err := partitioner.Compile(m, p, fix)
	if err != nil {
		return nil, err
	}
	return &ExecutionPlan{
		APIVersion:      manifest.APIVersion,
		Kind:            "ExecutionPlan",
		ManifestID:      m.Metadata.ID,
		Edition:         m.Edition,
		Layout:          p.Layout,
		Bootloader:      m.Bootloader,
		WipePolicy:      p.WipePolicy,
		DryRun:          true,
		StorageGraph:    sg,
		SecretsRedacted: true,
	}, nil
}

func enforceWipePolicy(p *manifest.InstallPlan, fix *probe.Fixture) error {
	if p.WipePolicy == "selective-partitions" && p.Selective != nil {
		disk, ok := fix.FindDisk(p.Selective.Disk)
		if !ok {
			return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): disk %s not found", p.Selective.Disk)
		}
		return selective.Validate(p.Selective, disk)
	}
	if p.WipePolicy == "fail-closed" {
		for _, dp := range p.Disks.System {
			if d, ok := fix.FindDisk(dp); ok {
				if d.Mounted {
					return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (wipePolicy=fail-closed): target disk %s is currently mounted", dp)
				}
				if d.IsNonEmpty() {
					return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (wipePolicy=fail-closed): target disk %s is non-empty (%s). Pass --force-wipe, set wipePolicy: allow-wipe-existing, or configure selective-partitions.", dp, d.Summary)
				}
			}
		}
	}
	return nil
}
