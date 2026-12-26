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

// NICDevice describes a physical network interface discovered via sysfs.
type NICDevice struct {
	Name      string `json:"name"`
	MAC       string `json:"mac,omitempty"`
	Driver    string `json:"driver,omitempty"`
	PCIAddr   string `json:"pciAddr,omitempty"`
	AdminUp   bool   `json:"adminUp,omitempty"`
	Carrier   bool   `json:"carrier,omitempty"`
	SpeedMbps int    `json:"speedMbps,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
}

// DiskDevice represents a discovered block device and its probe metadata.
type DiskDevice struct {
	Path       string              `json:"path"`
	SizeMB     int64               `json:"sizeMB"`
	Removable  bool                `json:"removable,omitempty"`
	Mounted    bool                `json:"mounted,omitempty"`
	BootMedium bool                `json:"bootMedium,omitempty"`
	ReadOnly   bool                `json:"readOnly,omitempty"`
	Model      string              `json:"model,omitempty"`
	Transport  string              `json:"transport,omitempty"`
	HasTable   bool                `json:"hasTable,omitempty"`
	Summary    string              `json:"summary,omitempty"`
	Partitions []ExistingPartition `json:"partitions,omitempty"`
	ZfsPool    string              `json:"zfsPool,omitempty"`
	RaidMember bool                `json:"raidMember,omitempty"`
}

// Fixture holds probed host disks, NICs, CPU ISA, and RAM metadata.
type Fixture struct {
	HostRAMMB     int          `json:"hostRAMMB,omitempty"`
	UEFI          bool         `json:"uefi,omitempty"`
	CPUArch       string       `json:"cpuArch,omitempty"`
	CPUISALevel   string       `json:"cpuISALevel,omitempty"`
	BootMediaDisk string       `json:"bootMediaDisk,omitempty"`
	NICs          []NICDevice  `json:"nics,omitempty"`
	Disks         []DiskDevice `json:"disks"`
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
