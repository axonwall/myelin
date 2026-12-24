package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/axonwall/myelin/pkg/apply"
	"github.com/axonwall/myelin/pkg/lifecycle"
	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/probe"
	"github.com/axonwall/myelin/pkg/tui"
)

const version = "0.1.0"

func main() {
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

func runProbe(args []string) error {
	flags, err := parseFlags(args, map[string]bool{"--probe-fixture": true, "--json": false})
	if err != nil {
		return err
	}
	if flags["--probe-fixture"] == "" {
		return manifest.NewExitError(manifest.ExitValidation, "Error: --probe-fixture is required in unprivileged mode")
	}
	fix, err := probe.LoadFixture(flags["--probe-fixture"])
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "Error: load probe fixture: %v", err)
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
	fix, err := probe.LoadFixture(flags["--probe-fixture"])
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
		"--force-wipe": false, "--dry-run": false, "--json": false,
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
	fix, err := probe.LoadFixture(flags["--probe-fixture"])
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
		JSONEvents:    flags["--json"] == "true",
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
	fix, err := probe.LoadFixture(flags["--probe-fixture"])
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

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
