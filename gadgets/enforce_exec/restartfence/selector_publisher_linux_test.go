//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

package restartfence

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type publisherWitnessTest struct {
	reserveErr, confirmErr error
	reserves, confirms     int
}

func (w *publisherWitnessTest) Reserve(current, next [32]byte) error {
	w.reserves++
	return w.reserveErr
}
func (w *publisherWitnessTest) Confirm(next [32]byte) error { w.confirms++; return w.confirmErr }

func publisherDirectoryTest(t *testing.T) (*selectorHostDirectory, string) {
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
func TestSelectorPublisherFilesystem(t *testing.T) {
	for _, mode := range []string{"success", "nil-witness", "reserve-denied", "confirm-denied", "residue", "symlink", "hardlink", "unsafe-mode", "oversized", "directory-replaced"} {
		t.Run(mode, func(t *testing.T) {
			d, path := publisherDirectoryTest(t)
			input, next, graph := transitionFixture()
			for name, value := range map[string][]byte{"authority.json": input.anchor, "retirement-selector.json": input.current} {
				if err := os.WriteFile(filepath.Join(path, name), value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			witness := &publisherWitnessTest{}
			var w SelectorPublicationWitness = witness
			fail := errors.New("independent witness denied")
			selector := filepath.Join(path, "retirement-selector.json")
			switch mode {
			case "nil-witness":
				w = nil
			case "reserve-denied":
				witness.reserveErr = fail
			case "confirm-denied":
				witness.confirmErr = fail
			case "residue":
				if err := os.WriteFile(filepath.Join(path, ".retirement-selector.pending"), []byte("unresolved"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(selector, selector+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(selector+".original", selector); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(selector, selector+".link"); err != nil {
					t.Fatal(err)
				}
			case "unsafe-mode":
				if err := os.Chmod(selector, 0666); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.WriteFile(selector, bytes.Repeat([]byte("x"), 8193), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory-replaced":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			read, persist, settle := selectorPublisherCallbacks(d, input.enrollment, next, w)
			out, err := executeSelectorTransition(t.Context(), graph, next, sha256.Sum256(next), read, persist, settle, func() error { return nil }, func() (uint64, error) { return 0, nil })
			if mode != "success" {
				if err == nil || out.verified {
					t.Fatalf("unsafe success: %+v %v", out, err)
				}
				return
			}
			if err != nil || !out.verified || witness.reserves != 1 || witness.confirms != 1 {
				t.Fatalf("%+v %v witness=%+v", out, err, witness)
			}
			got, err := os.ReadFile(selector)
			if err != nil || !bytes.Equal(got, next) {
				t.Fatalf("readback %v", err)
			}
			// A new independent reservation is mandatory even for an idempotent call.
			read, persist, settle = selectorPublisherCallbacks(d, input.enrollment, next, w)
			out, err = executeSelectorTransition(t.Context(), graph, next, sha256.Sum256(next), read, persist, settle, func() error { return nil }, func() (uint64, error) { return 0, nil })
			if err != nil || !out.verified || !out.already || witness.reserves != 2 || witness.confirms != 2 {
				t.Fatalf("retry %+v %v witness=%+v", out, err, witness)
			}
		})
	}
}
func TestSelectorPublisherRejectsMissingWitnessBeforeHostAccess(t *testing.T) {
	_, err := PublishDesignatedSelector(t.Context(), []byte("x"), sha256.Sum256([]byte("x")), nil, nil)
	if !errors.Is(err, errRetirementConfirmation) {
		t.Fatal(err)
	}
}
