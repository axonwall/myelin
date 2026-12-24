package apply

import (
	"context"
	"fmt"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
)

func setupRaids(ctx context.Context, r Runner, sg *partitioner.StorageGraph) error {
	for _, raid := range sg.Raids {
		args := []string{
			"--create", "--run",
			"--level=1",
			"--metadata=1.2",
			fmt.Sprintf("--raid-devices=%d", len(raid.Members)),
			"/dev/" + raid.Name,
		}
		args = append(args, raid.Members...)
		if out, err := r.Run(ctx, "", "mdadm", args...); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "mdadm %s failed: %v (%s)", raid.Name, err, out)
		}
	}
	return nil
}

func setupLUKS(ctx context.Context, r Runner, sg *partitioner.StorageGraph, p *manifest.InstallPlan) ([]string, error) {
	var crypttab []string
	keyRef := ""
	if p != nil && p.Encryption != nil {
		keyRef = p.Encryption.PassphraseRef
	}
	for _, l := range sg.LUKS {
		if l.EphemeralCryptSwap {
			crypttab = append(crypttab, fmt.Sprintf("%s %s /dev/urandom swap,cipher=aes-xts-plain64,size=256", l.Name, l.Source))
			continue
		}
		if keyRef == "" || (!strings.HasPrefix(keyRef, "/run/myelin/") && !strings.HasPrefix(keyRef, "fd:")) {
			return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: LUKS2 volume %s requires /run/myelin/* or fd:* passphraseRef", l.Name)
		}
		fmtArgs := []string{
			"luksFormat", "--batch-mode", "--type", "luks2",
			"--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha512",
			l.Source, "--key-file", keyRef,
		}
		if out, err := r.Run(ctx, "", "cryptsetup", fmtArgs...); err != nil {
			return nil, manifest.NewExitError(manifest.ExitRuntimeError, "cryptsetup luksFormat %s failed: %v (%s)", l.Source, err, out)
		}
		if out, err := r.Run(ctx, "", "cryptsetup", "open", "--key-file", keyRef, l.Source, l.Name); err != nil {
			return nil, manifest.NewExitError(manifest.ExitRuntimeError, "cryptsetup open %s failed: %v (%s)", l.Source, err, out)
		}
		if l.TPM2 {
			if out, err := r.Run(ctx, "", "systemd-cryptenroll", "--tpm2-device=auto", "--tpm2-pcrs=0+2+7", l.Source); err != nil {
				return nil, manifest.NewExitError(manifest.ExitRuntimeError, "systemd-cryptenroll %s failed: %v (%s)", l.Source, err, out)
			}
		}
		crypttab = append(crypttab, fmt.Sprintf("%s %s none luks,tpm2-device=auto", l.Name, l.Source))
	}
	return crypttab, nil
}
