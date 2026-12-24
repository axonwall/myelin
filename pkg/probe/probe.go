package probe

import (
	"encoding/json"
	"os"
)

// ExistingPartition describes a partition discovered on a target disk.
type ExistingPartition struct {
	Number      int      `json:"number"`
	Path        string   `json:"path"`
	SizeMB      int64    `json:"sizeMB"`
	PartType    string   `json:"partType,omitempty"`
	FSType      string   `json:"fsType,omitempty"`
	Label       string   `json:"label,omitempty"`
	PartLabel   string   `json:"partLabel,omitempty"`
	Mountpoints []string `json:"mountpoints,omitempty"`
}

// DiskDevice represents a discovered block device and its probe metadata.
type DiskDevice struct {
	Path        string              `json:"path"`
	SizeMB      int64               `json:"sizeMB"`
	Removable   bool                `json:"removable,omitempty"`
	Mounted     bool                `json:"mounted,omitempty"`
	HasTable    bool                `json:"hasTable,omitempty"`
	Summary     string              `json:"summary,omitempty"`
	Partitions  []ExistingPartition `json:"partitions,omitempty"`
	ZfsPool     string              `json:"zfsPool,omitempty"`
	RaidMember  bool                `json:"raidMember,omitempty"`
}

// Fixture holds probed host disks and RAM metadata for unprivileged planning/tests.
type Fixture struct {
	HostRAMMB int          `json:"hostRAMMB,omitempty"`
	UEFI      bool         `json:"uefi,omitempty"`
	Disks     []DiskDevice `json:"disks"`
}

// LoadFixture loads a probe fixture JSON file.
func LoadFixture(path string) (*Fixture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// IsNonEmpty reports whether a disk holds existing partitions, signatures, or pools.
func (d DiskDevice) IsNonEmpty() bool {
	return d.HasTable || len(d.Partitions) > 0 || d.ZfsPool != "" || d.RaidMember || d.Summary != ""
}

// FindDisk looks up a DiskDevice by block path.
func (f *Fixture) FindDisk(path string) (DiskDevice, bool) {
	for _, d := range f.Disks {
		if d.Path == path {
			return d, true
		}
	}
	return DiskDevice{}, false
}
