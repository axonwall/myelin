package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/axonwall/myelin/pkg/apply"
	"github.com/axonwall/myelin/pkg/edgevault"
	"github.com/axonwall/myelin/pkg/lifecycle"
	"github.com/axonwall/myelin/pkg/liveinit"
	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/preset"
	"github.com/axonwall/myelin/pkg/probe"
	"github.com/axonwall/myelin/pkg/tui"
)

var version = "0.4.0"

func main() {
	if os.Getpid() == 1 {
		if err := liveinit.RunLiveInit(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(manifest.ExitCode(err))
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin <version|manifest|probe|plan|boot-plan|update>")
	}
	switch args[0] {
	case "version":
		fmt.Printf("myelin %s (apiVersion=%s)\n", version, manifest.APIVersion)
		return nil
	case "manifest":
		return runManifest(args[1:])
	case "probe":
		return runProbe(args[1:])
	case "plan":
		return runPlan(args[1:])
	case "apply":
		return runApply(args[1:])
	case "tui":
		return runTUI(args[1:])
	case "wizard":
		return runWizard(args[1:])
	case "live-init":
		return liveinit.RunLiveInit(context.Background())
	case "preset":
		return runPreset(args[1:])
	case "usb-seed":
		return runUSBSeed(args[1:])
	case "boot-plan":
		return runBootPlan(args[1:])
	case "stage":
		return runStage(args[1:])
	case "commit":
		return runCommit(args[1:])
	case "rollback":
		return runRollback(args[1:])
	case "update":
		return runUpdate(args[1:])
	case "vault":
		return runVault(args[1:])
	default:
		return manifest.NewExitError(manifest.ExitValidation, "Error: unknown command %q", args[0])
	}
}

func runManifest(args []string) error {
	if len(args) != 2 || args[0] != "validate" {
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin manifest validate <file>")
	}
	m, err := manifest.LoadManifest(args[1])
	if err != nil {
		return err
	}
	fmt.Printf("OK: manifest valid (id=%s, edition=%s, stateDirName=%s, defaultLayout=%s, layouts=%s, artifacts=%d)\n",
		m.Metadata.ID, m.Edition, m.Branding.StateDirName, m.DefaultLayout, strings.Join(m.SupportedLayouts, ","), len(m.Artifacts))
	return nil
}

func loadOrProbe(fixturePath string) (*probe.Fixture, error) {
	if strings.TrimSpace(fixturePath) != "" {
		return probe.LoadFixture(fixturePath)
	}
	return probe.ProbeHost(probe.ProbeOptions{})
}

func runProbe(args []string) error {
	flags, err := parseFlags(args, map[string]bool{"--probe-fixture": true, "--json": false})
	if err != nil {
		return err
	}
	fix, err := loadOrProbe(flags["--probe-fixture"])
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "Error: probe host: %v", err)
	}
	return printJSON(fix)
}

func runPlan(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--manifest": true, "--config": true, "--probe-fixture": true, "--json": false, "--force-wipe": false,
	})
	if err != nil {
		return err
	}
	m, err := manifest.LoadManifest(flags["--manifest"])
	if err != nil {
		return err
	}
	p, err := manifest.LoadInstallPlan(flags["--config"])
	if err != nil {
		return err
	}
	if flags["--force-wipe"] == "true" {
		p.WipePolicy = "allow-wipe-existing"
	}
	fix, err := loadOrProbe(flags["--probe-fixture"])
	if err != nil {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: load probe fixture: %v", err)
	}
	ep, err := plan.Build(m, p, fix)
	if err != nil {
		return err
	}
	return printJSON(ep)
}

func runApply(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--manifest": true, "--config": true, "--probe-fixture": true,
		"--artifact-dir": true, "--pubkey": true, "--target-image": true,
		"--allowed-disks": true, "--require-allowed-disks": false,
		"--force-wipe": false, "--dry-run": false, "--json": false, "--native": false,
	})
	if err != nil {
		return err
	}
	allowedDisks := resolveAllowedDisks(
		flags["--allowed-disks"],
		os.Getenv("MYELIN_ALLOWED_DISKS"),
		readProcCmdline(),
	)
	if flags["--require-allowed-disks"] == "true" && len(allowedDisks) == 0 {
		return manifest.NewExitError(
			manifest.ExitSafetyRefuse,
			"Refused: --require-allowed-disks is set but no allowed disks were provided (use --allowed-disks, MYELIN_ALLOWED_DISKS, or myelin.allowed_disks=)",
		)
	}
	m, err := manifest.LoadManifest(flags["--manifest"])
	if err != nil {
		return err
	}
	p, err := manifest.LoadInstallPlan(flags["--config"])
	if err != nil {
		return err
	}
	if flags["--force-wipe"] == "true" {
		p.WipePolicy = "allow-wipe-existing"
	}
	fix, err := loadOrProbe(flags["--probe-fixture"])
	if err != nil {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: load probe fixture: %v", err)
	}
	ep, err := plan.Build(m, p, fix)
	if err != nil {
		return err
	}
	return apply.Execute(context.Background(), apply.Options{
		Manifest:      m,
		Plan:          p,
		ExecutionPlan: ep,
		ArtifactDir:   flags["--artifact-dir"],
		PubKeyPath:    flags["--pubkey"],
		TargetImage:   flags["--target-image"],
		DryRun:        flags["--dry-run"] == "true",
		NativeMode:    flags["--native"] == "true",
		JSONEvents:    flags["--json"] == "true",
		AllowedDisks:  allowedDisks,
	})
}

func runTUI(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--manifest": true, "--config": true, "--probe-fixture": true, "--non-interactive": false,
	})
	if err != nil {
		return err
	}
	m, err := manifest.LoadManifest(flags["--manifest"])
	if err != nil {
		return err
	}
	fix, err := loadOrProbe(flags["--probe-fixture"])
	if err != nil {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: load probe fixture: %v", err)
	}
	var p *manifest.InstallPlan
	if flags["--config"] != "" {
		p, err = manifest.LoadInstallPlan(flags["--config"])
		if err != nil {
			return err
		}
	}
	st, err := tui.NewEditorState(m, p, fix)
	if err != nil {
		return err
	}
	if flags["--non-interactive"] == "true" {
		fmt.Print(st.Render())
		return nil
	}
	return tui.RunInteractive(os.Stdin, os.Stdout, st)
}

func runWizard(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--manifest": true, "--preset-dir": true, "--artifact-dir": true,
		"--pubkey": true, "--target-image": true, "--autoinstall-preset": true,
		"--target-disk": true, "--yes": false,
		"--preset-pubkey": true, "--sig": true,
		"--require-signed": false, "--allow-unsigned-lab": false,
	})
	if err != nil {
		return err
	}
	m, err := manifest.LoadManifest(flags["--manifest"])
	if err != nil {
		return err
	}
	pubKey := resolvePresetPubKey(flags["--preset-pubkey"])
	isUnattended := strings.TrimSpace(flags["--autoinstall-preset"]) != ""
	requireSigned := flags["--require-signed"] == "true" || isUnattended
	allowUnsignedLab := flags["--allow-unsigned-lab"] == "true"
	shouldVerify := strings.TrimSpace(flags["--preset-pubkey"]) != "" ||
		strings.TrimSpace(flags["--sig"]) != "" ||
		pubKey != "" ||
		requireSigned

	var presets []*preset.InstallPreset
	if shouldVerify {
		presets, err = preset.LoadPresetsFromDirVerified(flags["--preset-dir"], preset.SignatureVerifyOptions{
			PubKeyPEMPath:    pubKey,
			SigPath:          flags["--sig"],
			AllowUnsignedLab: allowUnsignedLab,
		})
	} else {
		presets, err = preset.LoadPresetsFromDir(flags["--preset-dir"])
	}
	if err != nil {
		return err
	}
	return tui.RunWizard(context.Background(), os.Stdin, os.Stdout, tui.WizardOptions{
		Manifest:          m,
		Presets:           presets,
		ArtifactDir:       flags["--artifact-dir"],
		PubKeyPath:        flags["--pubkey"],
		TargetImage:       flags["--target-image"],
		AutoInstallPreset: flags["--autoinstall-preset"],
		TargetDisk:        flags["--target-disk"],
		AssumeYes:         flags["--yes"] == "true",
	})
}

func runPreset(args []string) error {
	if len(args) < 2 {
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin preset <validate|inspect|list> <file-or-dir> [--preset-pubkey <pem>] [--sig <file>] [--require-signed] [--allow-unsigned-lab]")
	}
	sub := args[0]
	flags, positional, err := parseFlagsAndArgs(args[1:], map[string]bool{
		"--preset-pubkey": true, "--sig": true, "--require-signed": false, "--allow-unsigned-lab": false,
	})
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin preset <validate|inspect|list> <file-or-dir> [--preset-pubkey <pem>] [--sig <file>] [--require-signed] [--allow-unsigned-lab]")
	}
	target := positional[0]
	shouldVerify := strings.TrimSpace(flags["--preset-pubkey"]) != "" ||
		strings.TrimSpace(flags["--sig"]) != "" ||
		flags["--require-signed"] == "true"
	verifyOpts := preset.SignatureVerifyOptions{
		PresetPath:       target,
		SigPath:          flags["--sig"],
		PubKeyPEMPath:    resolvePresetPubKey(flags["--preset-pubkey"]),
		AllowUnsignedLab: flags["--allow-unsigned-lab"] == "true",
	}

	switch sub {
	case "validate", "inspect":
		var pr *preset.InstallPreset
		if shouldVerify {
			pr, err = preset.LoadPresetVerified(verifyOpts)
		} else {
			pr, err = preset.LoadPreset(target)
		}
		if err != nil {
			return err
		}
		if sub == "inspect" {
			return printJSON(pr)
		}
		fmt.Printf("OK: preset valid (id=%s, layout=%s, title=%s)\n", pr.Metadata.ID, pr.Plan.Layout, pr.Metadata.Title)
		return nil
	case "list":
		var list []*preset.InstallPreset
		if shouldVerify {
			list, err = preset.LoadPresetsFromDirVerified(target, verifyOpts)
		} else {
			list, err = preset.LoadPresetsFromDir(target)
		}
		if err != nil {
			return err
		}
		return printJSON(list)
	default:
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin preset <validate|inspect|list> <file-or-dir> [--preset-pubkey <pem>] [--sig <file>] [--require-signed] [--allow-unsigned-lab]")
	}
}

func runUSBSeed(args []string) error {
	opts := preset.SeedOptions{SecretFiles: make(map[string]string)}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--base-iso":
			i++
			opts.BaseISO = args[i]
		case "--out":
			i++
			opts.OutISO = args[i]
		case "--seed-dir":
			i++
			opts.SeedDir = args[i]
		case "--ca-cert":
			i++
			opts.CACertFile = args[i]
		case "--default-preset":
			i++
			opts.DefaultPreset = args[i]
		case "--preset":
			i++
			opts.PresetFiles = append(opts.PresetFiles, args[i])
		case "--secret":
			i++
			parts := strings.SplitN(args[i], "=", 2)
			if len(parts) != 2 {
				return manifest.NewExitError(manifest.ExitValidation, "invalid --secret format (expected name=path)")
			}
			opts.SecretFiles[parts[0]] = parts[1]
		default:
			return manifest.NewExitError(manifest.ExitValidation, "unknown usb-seed flag: %s", args[i])
		}
	}
	if err := preset.SeedISO(opts); err != nil {
		return err
	}
	if opts.SeedDir != "" {
		fmt.Printf("OK: seeded Myelin directory %s (%d presets, %d secrets)\n", opts.SeedDir, len(opts.PresetFiles), len(opts.SecretFiles))
		return nil
	}
	fmt.Printf("OK: wrote seeded ISO %s (%d presets, %d secrets)\n", opts.OutISO, len(opts.PresetFiles), len(opts.SecretFiles))
	return nil
}

func runBootPlan(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--current": true, "--update": true, "--cmdline-override": true, "--json": false,
	})
	if err != nil {
		return err
	}
	if err := lifecycle.ValidateKexecCmdline(flags["--cmdline-override"]); err != nil {
		return err
	}
	state, err := lifecycle.LoadState(flags["--current"])
	if err != nil {
		return err
	}
	upd, err := lifecycle.LoadUpdate(flags["--update"])
	if err != nil {
		return err
	}
	return printJSON(lifecycle.ClassifyTransition(*state, *upd))
}

func runStage(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--state-file": true, "--manifest": true, "--artifact-file": true,
		"--target": true, "--sig": true, "--pubkey": true,
	})
	if err != nil {
		return err
	}
	m, err := manifest.LoadManifest(flags["--manifest"])
	if err != nil {
		return err
	}
	rec, err := lifecycle.LoadStateRecord(flags["--state-file"])
	if err != nil {
		return err
	}
	mgr := lifecycle.DefaultManager()
	target := flags["--target"]
	if target == "" {
		target = "standby"
	}
	if err := mgr.StageUpdate(rec, m.Artifacts[0], target, flags["--artifact-file"], flags["--sig"], flags["--pubkey"]); err != nil {
		return err
	}
	if err := lifecycle.SaveStateRecord(flags["--state-file"], rec); err != nil {
		return err
	}
	return printJSON(rec)
}

func runCommit(args []string) error {
	flags, err := parseFlags(args, map[string]bool{"--state-file": true})
	if err != nil {
		return err
	}
	rec, err := lifecycle.LoadStateRecord(flags["--state-file"])
	if err != nil {
		return err
	}
	if err := lifecycle.DefaultManager().Commit(rec); err != nil {
		return err
	}
	if err := lifecycle.SaveStateRecord(flags["--state-file"], rec); err != nil {
		return err
	}
	return printJSON(rec)
}

func runRollback(args []string) error {
	flags, err := parseFlags(args, map[string]bool{"--state-file": true, "--previous": true})
	if err != nil {
		return err
	}
	rec, err := lifecycle.LoadStateRecord(flags["--state-file"])
	if err != nil {
		return err
	}
	if err := lifecycle.DefaultManager().Rollback(rec, flags["--previous"]); err != nil {
		return err
	}
	if err := lifecycle.SaveStateRecord(flags["--state-file"], rec); err != nil {
		return err
	}
	return printJSON(rec)
}

func runUpdate(args []string) error {
	flags, err := parseFlags(args, map[string]bool{
		"--current": true, "--update": true, "--bmc-driver": true, "--unattended": false,
	})
	if err != nil {
		return err
	}
	state, err := lifecycle.LoadState(flags["--current"])
	if err != nil {
		return err
	}
	upd, err := lifecycle.LoadUpdate(flags["--update"])
	if err != nil {
		return err
	}
	bp := lifecycle.ClassifyTransition(*state, *upd)
	if bp.Mode == "cold-boot" && flags["--bmc-driver"] == "" {
		return manifest.NewExitError(manifest.ExitColdBootReq, "ACTION_REQUIRED: COLD_BOOT (reasons: %s). One-shot target staged; remove and restore AC/DC power.", strings.Join(bp.Reasons, ","))
	}
	return printJSON(bp)
}

func runVault(args []string) error {
	if len(args) == 0 {
		return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin vault <inspect|list|export> --device <path> [--offset-mib <N>] [--id <objId>] [--out <file>] [--key-file <path>]")
	}
	sub := args[0]
	flags, err := parseFlags(args[1:], map[string]bool{
		"--device": true, "--offset-mib": true, "--id": true, "--out": true, "--key-file": true, "--json": false,
	})
	if err != nil {
		return err
	}
	devPath := strings.TrimSpace(flags["--device"])
	if devPath == "" {
		return manifest.NewExitError(manifest.ExitValidation, "Error: --device is required")
	}
	explicitOff := int64(-1)
	if raw := strings.TrimSpace(flags["--offset-mib"]); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return manifest.NewExitError(manifest.ExitValidation, "Error: invalid --offset-mib %q", raw)
		}
		explicitOff = n
	}
	offBytes, err := edgevault.LocateVaultPartition(devPath, explicitOff)
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "locate AXON_VAULT: %v", err)
	}
	f, err := os.Open(devPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "open %s: %v", devPath, err)
	}
	defer f.Close()

	switch sub {
	case "inspect":
		sum, _, err := edgevault.Inspect(f, offBytes)
		if err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "vault inspect failed: %v", err)
		}
		return printJSON(sum)
	case "list":
		_, idx, err := edgevault.Inspect(f, offBytes)
		if err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "vault list failed: %v", err)
		}
		return printJSON(idx.Objects)
	case "export":
		objID := strings.TrimSpace(flags["--id"])
		outPath := strings.TrimSpace(flags["--out"])
		if objID == "" || outPath == "" {
			return manifest.NewExitError(manifest.ExitValidation, "Usage: myelin vault export --device <path> --id <objId> --out <file> [--key-file <path>]")
		}
		meta, data, err := edgevault.ExportObject(f, offBytes, objID)
		if err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "vault export failed: %v", err)
		}
		if kf := strings.TrimSpace(flags["--key-file"]); kf != "" {
			key, err := os.ReadFile(kf)
			if err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "read --key-file: %v", err)
			}
			key = []byte(strings.TrimSpace(string(key)))
			if len(key) != 32 {
				key, err = os.ReadFile(kf)
				if err != nil || len(key) != 32 {
					return manifest.NewExitError(manifest.ExitValidation, "Error: --key-file must contain a 32-byte raw master key")
				}
			}
			data, err = edgevault.DecryptAES256GCM(key, *meta, data)
			if err != nil {
				return manifest.NewExitError(manifest.ExitVerifyError, "decrypt failed: %v", err)
			}
		}
		if err := os.WriteFile(outPath, data, 0o600); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "write --out: %v", err)
		}
		return printJSON(map[string]any{"id": meta.ID, "tier": meta.Tier, "bytes": len(data), "out": outPath, "decrypted": flags["--key-file"] != ""})
	default:
		return manifest.NewExitError(manifest.ExitValidation, "Error: unknown vault subcommand %q", sub)
	}
}

func parseFlags(args []string, spec map[string]bool) (map[string]string, error) {
	out := make(map[string]string)
	for i := 0; i < len(args); i++ {
		tok := args[i]
		takesVal, ok := spec[tok]
		if !ok {
			return nil, manifest.NewExitError(manifest.ExitValidation, "Error: unknown flag: %s", tok)
		}
		if !takesVal {
			out[tok] = "true"
			continue
		}
		if i+1 >= len(args) {
			return nil, manifest.NewExitError(manifest.ExitValidation, "Error: flag %s requires a value", tok)
		}
		i++
		out[tok] = args[i]
	}
	return out, nil
}

func parseFlagsAndArgs(args []string, spec map[string]bool) (map[string]string, []string, error) {
	out := make(map[string]string)
	var positional []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if !strings.HasPrefix(tok, "-") {
			positional = append(positional, tok)
			continue
		}
		takesVal, ok := spec[tok]
		if !ok {
			return nil, nil, manifest.NewExitError(manifest.ExitValidation, "Error: unknown flag: %s", tok)
		}
		if !takesVal {
			out[tok] = "true"
			continue
		}
		if i+1 >= len(args) {
			return nil, nil, manifest.NewExitError(manifest.ExitValidation, "Error: flag %s requires a value", tok)
		}
		i++
		out[tok] = args[i]
	}
	return out, positional, nil
}

func parseCSVList(raw string) []string {
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func resolveAllowedDisks(flagVal, envVal, cmdline string) []string {
	if strings.TrimSpace(flagVal) != "" {
		return parseCSVList(flagVal)
	}
	if strings.TrimSpace(envVal) != "" {
		return parseCSVList(envVal)
	}
	if cmdVal := extractCmdlineArg(cmdline, "myelin.allowed_disks"); cmdVal != "" {
		return parseCSVList(cmdVal)
	}
	return nil
}

func resolvePresetPubKey(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("MYELIN_PRESET_PUBKEY")); v != "" {
		return v
	}
	if _, err := os.Stat(preset.DefaultPresetPubKeyPath); err == nil {
		return preset.DefaultPresetPubKeyPath
	}
	return ""
}

func readProcCmdline() string {
	b, _ := os.ReadFile("/proc/cmdline")
	return string(b)
}

func extractCmdlineArg(cmdline, key string) string {
	pfx := key + "="
	for _, tok := range strings.Fields(cmdline) {
		if strings.HasPrefix(tok, pfx) {
			return strings.TrimPrefix(tok, pfx)
		}
	}
	return ""
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
