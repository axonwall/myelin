package apply

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/probe"
)

type fakeRunner struct {
	calls []string
}

func (f *fakeRunner) Run(_ context.Context, _ string, bin string, args ...string) (string, error) {
	f.calls = append(f.calls, bin+" "+strings.Join(args, " "))
	if bin == "losetup" {
		return "/dev/loop9", nil
	}
	return "", nil
}

func TestExecuteTargetImageDryAndMocked(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/axonwall-uki.yaml")
	p, _ := manifest.LoadInstallPlan("../../testdata/uki-dual-esp.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-16g.json")
	ep, err := plan.Build(m, p, fix)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	fr := &fakeRunner{}
	if err := Execute(context.Background(), Options{
		Manifest:      m,
		Plan:          p,
		ExecutionPlan: ep,
		TargetImage:   "mock.raw",
		JSONEvents:    true,
		Runner:        fr,
		Out:           &out,
	}); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{"losetup --find --show --partscan mock.raw", "sfdisk --wipe always", "mkfs.vfat -F 32", "losetup -d /dev/loop9"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected call %q in:\n%s", want, joined)
		}
	}
	if !strings.Contains(out.String(), `"phase":6`) {
		t.Fatalf("expected JSONL phase 6 event, got:\n%s", out.String())
	}
}

func TestExecuteRejectsNonRootWithoutTargetImage(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/axonwall-uki.yaml")
	p, _ := manifest.LoadInstallPlan("../../testdata/uki-dual-esp.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-16g.json")
	ep, _ := plan.Build(m, p, fix)
	err := Execute(context.Background(), Options{
		Manifest:      m,
		Plan:          p,
		ExecutionPlan: ep,
		Runner:        &fakeRunner{},
	})
	if manifest.ExitCode(err) != manifest.ExitRuntimeError {
		t.Fatalf("expected exit 1 for non-root apply without --target-image, got %v", err)
	}
}
