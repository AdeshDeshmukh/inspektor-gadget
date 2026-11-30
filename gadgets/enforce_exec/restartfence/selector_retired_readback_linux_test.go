//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func terminalFixture(t *testing.T) (selectorTransitionInput, []byte, []byte, enrolledGraphReceipt) {
	t.Helper()
	input, paused, graph := transitionFixture()
	staged, err := PrepareStagedSelector(input.anchor, input.enrollment, paused, SelectorStage{SuccessorUID: "actual-successor", SuccessorRevision: 2, PlanSHA256: sha256.Sum256([]byte("plan")), FleetSHA256: sha256.Sum256([]byte("fleet"))})
	if err != nil {
		t.Fatal(err)
	}
	active, err := PrepareActiveSelector(input.anchor, input.enrollment, staged, sha256.Sum256([]byte("activation")))
	if err != nil {
		t.Fatal(err)
	}
	return input, staged, active, graph
}
func terminalDirectory(t *testing.T) (*selectorHostDirectory, string) {
	t.Helper()
	base := t.TempDir()
	path, err := os.MkdirTemp(base, "rootless-")
	if err != nil {
		t.Fatal(err)
	}
	reopen := func() (int, error) {
		return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	fd, err := reopen()
	if err != nil {
		t.Fatal(err)
	}
	d := &selectorHostDirectory{fd: fd, uid: uint32(os.Getuid()), reopen: reopen}
	if err = d.stat(fd, &d.identity); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
	})
	return d, path
}
func TestTerminalRetirementRequiresCanonicalActive(t *testing.T) {
	input, staged, active, _ := terminalFixture(t)
	_, paused, _ := transitionFixture()
	for _, v := range [][]byte{input.current, paused, staged, append(bytes.Clone(active), '\n')} {
		if err := validateTerminalSelector(input.anchor, input.enrollment, v, sha256.Sum256(v)); err == nil {
			t.Fatal("accepted noncanonical/non-active")
		}
	}
	var fields map[string]any
	if json.Unmarshal(active, &fields) != nil {
		t.Fatal("fixture")
	}
	ordered, _ := json.Marshal(fields)
	if err := validateTerminalSelector(input.anchor, input.enrollment, ordered, sha256.Sum256(ordered)); err == nil {
		t.Fatal("accepted noncanonical ordering")
	}
	if err := validateTerminalSelector(input.anchor, input.enrollment, active, sha256.Sum256(active)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDesignatedRetirement(t.Context(), input.anchor, input.enrollment, paused, sha256.Sum256(paused)); err == nil {
		t.Fatal("accepted PAUSED before host access")
	}
}
func TestTerminalRetirementFilesystemAndKernelReadback(t *testing.T) {
	for _, mode := range []string{"success", "zero-state", "live-state", "state-error", "second-state-change", "authority-change", "selector-change", "directory-replaced", "graph-identity", "graph-missing", "graph-after-state", "cancelled", "selector-absent", "selector-symlink", "authority-unsafe", "wrong-digest"} {
		t.Run(mode, func(t *testing.T) {
			input, _, active, graph := terminalFixture(t)
			d, path := terminalDirectory(t)
			anchorPath := filepath.Join(path, "authority.json")
			selectorPath := filepath.Join(path, "retirement-selector.json")
			write := func(path string, value []byte) {
				t.Helper()
				if err := os.WriteFile(path, value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(anchorPath, input.anchor)
			if mode != "selector-absent" {
				if mode == "selector-symlink" {
					if err := os.Symlink(anchorPath, selectorPath); err != nil {
						t.Fatal(err)
					}
				} else {
					write(selectorPath, active)
				}
			}
			if mode == "authority-unsafe" {
				if err := os.Chmod(anchorPath, 0666); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "graph-identity" {
				graph.bootID = "other-boot"
			}
			digest := sha256.Sum256(active)
			if mode == "wrong-digest" {
				digest = sha256.Sum256([]byte("other"))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads, checks := 0, 0
			state := func() (uint64, error) {
				reads++
				switch mode {
				case "zero-state":
					return 0, nil
				case "live-state":
					return 1, nil
				case "state-error":
					return 0, errors.New("kernel read failed")
				case "second-state-change":
					if reads == 2 {
						return 0, nil
					}
				case "authority-change":
					if reads == 1 {
						write(anchorPath, []byte("{}"))
					}
				case "selector-change":
					if reads == 1 {
						write(selectorPath, []byte("{}"))
					}
				case "directory-replaced":
					if reads == 1 {
						if err := os.Rename(path, path+".retained"); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(path, 0700); err != nil {
							t.Fatal(err)
						}
					}
				case "cancelled":
					cancel()
				}
				return retired, nil
			}
			recheck := func() error {
				checks++
				if mode == "graph-missing" || mode == "graph-after-state" && reads >= 2 {
					return errors.New("graph absent or replaced")
				}
				return nil
			}
			got, err := readTerminalUnderLock(ctx, d, graph, input.anchor, input.enrollment, active, digest, recheck, state)
			if mode != "success" {
				if err == nil || got != (TerminalRetirementEvidence{}) {
					t.Fatalf("unsafe evidence %+v %v", got, err)
				}
				return
			}
			if err != nil || !got.Retired || got.State != retired || got.BootID != graph.bootID || got.Birth != [32]byte(graph.birth) || got.ObjectSHA256 != graph.objectSHA256 || got.ManifestSHA256 != graph.manifestSHA256 || got.AuthoritySHA256 != sha256.Sum256(input.anchor) || got.EnrollmentSHA256 != sha256.Sum256(input.enrollment) || got.SelectorSHA256 != digest || reads != 2 || checks != 4 {
				t.Fatalf("bad evidence %+v %v reads=%d checks=%d", got, err, reads, checks)
			}
			a, _ := os.ReadFile(anchorPath)
			s, _ := os.ReadFile(selectorPath)
			if !bytes.Equal(a, input.anchor) || !bytes.Equal(s, active) {
				t.Fatal("readback mutated protected bytes")
			}
		})
	}
}
