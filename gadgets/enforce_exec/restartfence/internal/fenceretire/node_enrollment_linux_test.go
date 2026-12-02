//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const testNodeBoot = "903609d8-c786-407b-bcdf-6c00cb064325"

func testNodeEnrollment() NodeEnrollment {
	return NodeEnrollment{BootID: testNodeBoot, Node: "node-a", Namespace: "kubescape", Release: "kubescape",
		Birth: [32]byte{1, 2}, ObjectSHA256: [32]byte{3, 4}, ManifestSHA256: [32]byte{5, 6}}
}

// testNodeRecords builds the record chain below a private base, with the
// given directory and file modes, and returns the store and the record path.
func testNodeRecords(t *testing.T, dirMode, fileMode os.FileMode, raw []byte) (NodeRecords, string) {
	t.Helper()
	base := testRecordBase(t)
	dir := filepath.Join(base, NodeEnrollmentDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for d := dir; d != base; d = filepath.Dir(d) {
		if err := os.Chmod(d, dirMode); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, nodeEnrollmentName(testNodeBoot))
	if raw != nil {
		if err := os.WriteFile(path, raw, fileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, fileMode); err != nil {
			t.Fatal(err)
		}
	}
	return NodeRecords{base: base, owner: uint32(os.Geteuid())}, path
}

// testRecordBase is a private base directory; t.TempDir follows the umask.
func testRecordBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestNodeEnrollmentRecordIsExactFormat3(t *testing.T) {
	want := testNodeEnrollment()
	raw, err := want.encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte(`{"format":3,"bootID":"`+testNodeBoot+`","node":"node-a","birth":"0102`)) {
		t.Fatalf("unexpected record encoding %s", raw)
	}
	got, err := decodeNodeEnrollment(raw)
	if err != nil || got != want {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	diagnosticsOnly := want
	diagnosticsOnly.Node, diagnosticsOnly.Namespace, diagnosticsOnly.Release = "", "", ""
	if raw, err := diagnosticsOnly.encode(); err != nil {
		t.Fatalf("diagnostics are optional: %v", err)
	} else if _, err := decodeNodeEnrollment(raw); err != nil {
		t.Fatalf("record without diagnostics refused: %v", err)
	}

	for name, mutate := range map[string]func(string) string{
		"format 2":       func(s string) string { return strings.Replace(s, `"format":3`, `"format":2`, 1) },
		"unknown field":  func(s string) string { return strings.Replace(s, `{"format":3,`, `{"format":3,"extra":1,`, 1) },
		"trailing bytes": func(s string) string { return s + "\n" },
		"upper boot":     func(s string) string { return strings.Replace(s, testNodeBoot, strings.ToUpper(testNodeBoot), 1) },
		"zero birth":     func(s string) string { return strings.Replace(s, `"birth":"0102`, `"birth":"0000`, 1) },
		"bad node":       func(s string) string { return strings.Replace(s, `"node":"node-a"`, `"node":"Node_A"`, 1) },
		"reordered": func(s string) string {
			return strings.Replace(s, `"format":3,"bootID":"`+testNodeBoot+`"`, `"bootID":"`+testNodeBoot+`","format":3`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeNodeEnrollment([]byte(mutate(string(raw)))); !errors.Is(err, errEnrollment) {
				t.Fatalf("mutated record accepted: %v", err)
			}
		})
	}
	for name, bad := range map[string]NodeEnrollment{
		"no boot":     {Birth: want.Birth, ObjectSHA256: want.ObjectSHA256, ManifestSHA256: want.ManifestSHA256},
		"no manifest": {BootID: testNodeBoot, Birth: want.Birth, ObjectSHA256: want.ObjectSHA256},
		"bad release": {BootID: testNodeBoot, Birth: want.Birth, ObjectSHA256: want.ObjectSHA256, ManifestSHA256: want.ManifestSHA256, Release: strings.Repeat("a", 54)},
	} {
		if _, err := bad.encode(); err == nil {
			t.Fatalf("%s: incomplete record encoded", name)
		}
	}
}

func TestNodeRecordReaderChecksOwnerAndWriteBits(t *testing.T) {
	raw, err := testNodeEnrollment().encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name              string
		dirMode, fileMode os.FileMode
		ok                bool
	}{
		{"private record", 0o700, 0o400, true},
		{"DirectoryOrCreate 0755 and a readable record", 0o755, 0o644, true},
		{"group-writable directory", 0o775, 0o400, false},
		{"other-writable directory", 0o757, 0o400, false},
		{"group-writable record", 0o700, 0o460, false},
		{"other-writable record", 0o700, 0o602, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records, _ := testNodeRecords(t, tc.dirMode, tc.fileMode, raw)
			got, read, err := records.Enrollment(testNodeBoot)
			if tc.ok {
				if err != nil || got != testNodeEnrollment() || !bytes.Equal(read, raw) {
					t.Fatalf("trusted record refused: %+v %v", got, err)
				}
				return
			}
			if err == nil || errors.Is(err, ErrNodeEnrollmentAbsent) {
				t.Fatalf("untrusted record accepted or read as absent: %v", err)
			}
		})
	}

	t.Run("foreign owner", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o700, 0o400, raw)
		records.owner++
		if _, _, err := records.Enrollment(testNodeBoot); err == nil || errors.Is(err, ErrNodeEnrollmentAbsent) {
			t.Fatalf("record of another owner accepted: %v", err)
		}
	})
	t.Run("symlinked record", func(t *testing.T) {
		records, path := testNodeRecords(t, 0o700, 0o400, nil)
		target := filepath.Join(t.TempDir(), "record")
		if err := os.WriteFile(target, raw, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, _, err := records.Enrollment(testNodeBoot); err == nil || errors.Is(err, ErrNodeEnrollmentAbsent) {
			t.Fatalf("symlinked record accepted: %v", err)
		}
	})
	t.Run("symlinked directory", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o700, 0o400, raw)
		dir := filepath.Join(records.base, NodeEnrollmentDir)
		moved := filepath.Join(records.base, "elsewhere")
		if err := os.Rename(dir, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, dir); err != nil {
			t.Fatal(err)
		}
		if _, _, err := records.Enrollment(testNodeBoot); err == nil || errors.Is(err, ErrNodeEnrollmentAbsent) {
			t.Fatalf("symlinked record directory accepted: %v", err)
		}
	})
	t.Run("record of another boot", func(t *testing.T) {
		other := testNodeEnrollment()
		other.BootID = "11111111-2222-3333-4444-555555555555"
		raw, err := other.encode()
		if err != nil {
			t.Fatal(err)
		}
		records, path := testNodeRecords(t, 0o700, 0o400, raw)
		if _, _, err := records.Enrollment(testNodeBoot); !errors.Is(err, errNode) {
			t.Fatalf("record naming another boot accepted under this boot's name: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, _, err := records.Enrollment(testNodeBoot); !errors.Is(err, ErrNodeEnrollmentAbsent) {
			t.Fatalf("missing record not absent: %v", err)
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		records := NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid())}
		if _, _, err := records.Enrollment(testNodeBoot); !errors.Is(err, ErrNodeEnrollmentAbsent) {
			t.Fatalf("missing directory not absent: %v", err)
		}
		if _, err := os.Stat(filepath.Join(records.base, "run")); !os.IsNotExist(err) {
			t.Fatal("reader created a directory")
		}
	})
	t.Run("non-canonical boot", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o700, 0o400, raw)
		if _, _, err := records.Enrollment("../" + testNodeBoot); !errors.Is(err, errNode) {
			t.Fatalf("non-canonical boot used in a record name: %v", err)
		}
	})
}

func TestDesignatedEnrollmentPrefersNodeRecordAndFallsBackOnlyOnAbsence(t *testing.T) {
	raw, err := testNodeEnrollment().encode()
	if err != nil {
		t.Fatal(err)
	}
	fleetResult := StartupEnrollment{BootID: testNodeBoot, AuthoritySHA256: [32]byte{9}}
	boot := func() (string, error) { return testNodeBoot, nil }

	t.Run("node record", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		fleetCalls := 0
		got, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			fleetCalls++
			return fleetResult, nil
		})
		want := testNodeEnrollment()
		if err != nil || fleetCalls != 0 || got.BootID != testNodeBoot || got.Birth != want.Birth ||
			got.ObjectSHA256 != want.ObjectSHA256 || got.ManifestSHA256 != want.ManifestSHA256 ||
			got.AuthoritySHA256 != sha256.Sum256(raw) {
			t.Fatalf("node record not selected: %+v %v (fleet calls %d)", got, err, fleetCalls)
		}
	})
	t.Run("absent record reads the fleet enrollment", func(t *testing.T) {
		records := NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid())}
		got, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		})
		if err != nil || got != fleetResult {
			t.Fatalf("fleet enrollment not used without a node record: %+v %v", got, err)
		}
	})
	t.Run("both enrollments", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		if err := os.MkdirAll(filepath.Join(records.base, fleetEnrollmentDir), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		}); !errors.Is(err, errEnrollment) {
			t.Fatalf("node with both enrollments accepted: %v", err)
		}
	})
	t.Run("both enrollments through the host view", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		records.hostRoot = t.TempDir()
		if err := os.MkdirAll(filepath.Join(records.hostRoot, fleetEnrollmentDir), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		})
		if !errors.Is(err, errEnrollment) || !strings.Contains(err.Error(), "both") {
			t.Fatalf("node with a node-local record and the host's fleet enrollment accepted: %v", err)
		}
	})
	t.Run("failed host fleet lookup is reported, not taken for both", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		records.hostRoot = filepath.Join(t.TempDir(), "missing")
		_, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		})
		if !errors.Is(err, errEnrollment) || !errors.Is(err, unix.ENOENT) || strings.Contains(err.Error(), "both") {
			t.Fatalf("failed host fleet lookup = %v", err)
		}
	})
	t.Run("failed fleet lookup is reported, not taken for both", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		// A regular file where the fleet path needs a directory: ENOTDIR.
		if err := os.WriteFile(filepath.Join(records.base, "etc"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		})
		if !errors.Is(err, errEnrollment) || !errors.Is(err, unix.ENOTDIR) || strings.Contains(err.Error(), "both") {
			t.Fatalf("failed fleet lookup = %v", err)
		}
	})
	t.Run("untrusted record never falls through", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o777, 0o400, raw)
		fleetCalls := 0
		if _, err := designatedEnrollmentWith(context.Background(), records, boot, func(context.Context) (StartupEnrollment, error) {
			fleetCalls++
			return fleetResult, nil
		}); err == nil || fleetCalls != 0 {
			t.Fatalf("untrusted record fell through to the fleet enrollment: %v (fleet calls %d)", err, fleetCalls)
		}
	})
	t.Run("unreadable boot", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		if _, err := designatedEnrollmentWith(context.Background(), records, func() (string, error) { return "", errNode },
			func(context.Context) (StartupEnrollment, error) { return fleetResult, nil }); !errors.Is(err, errNode) {
			t.Fatalf("unreadable boot accepted: %v", err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		records, _ := testNodeRecords(t, 0o755, 0o400, raw)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := designatedEnrollmentWith(ctx, records, boot, func(context.Context) (StartupEnrollment, error) {
			return fleetResult, nil
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled read accepted: %v", err)
		}
	})
}

func TestFleetManagedSeesTheHostRoot(t *testing.T) {
	mkdir := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	newRecords := func(t *testing.T) NodeRecords {
		return NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid()), hostRoot: t.TempDir()}
	}
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, r *NodeRecords)
		managed bool
		err     error
	}{
		{"absent in both views", func(*testing.T, *NodeRecords) {}, false, nil},
		{"present in this process's view", func(t *testing.T, r *NodeRecords) {
			mkdir(t, filepath.Join(r.base, fleetEnrollmentDir))
		}, true, nil},
		{"present on the host", func(t *testing.T, r *NodeRecords) {
			mkdir(t, filepath.Join(r.hostRoot, fleetEnrollmentDir))
		}, true, nil},
		{"present in both views", func(t *testing.T, r *NodeRecords) {
			mkdir(t, filepath.Join(r.base, fleetEnrollmentDir))
			mkdir(t, filepath.Join(r.hostRoot, fleetEnrollmentDir))
		}, true, nil},
		{"host fleet path is a dangling symlink", func(t *testing.T, r *NodeRecords) {
			mkdir(t, filepath.Join(r.hostRoot, "etc/kubescape"))
			if err := os.Symlink("/nowhere", filepath.Join(r.hostRoot, fleetEnrollmentDir)); err != nil {
				t.Fatal(err)
			}
		}, true, nil},
		{"absolute host symlink resolves on the host", func(t *testing.T, r *NodeRecords) {
			mkdir(t, filepath.Join(r.hostRoot, "etc"))
			mkdir(t, filepath.Join(r.hostRoot, "data/kubescape/fence-retirement"))
			if err := os.Symlink("/data/kubescape", filepath.Join(r.hostRoot, "etc/kubescape")); err != nil {
				t.Fatal(err)
			}
		}, true, nil},
		{"host symlink never resolves into this process's view", func(t *testing.T, r *NodeRecords) {
			// The link target exists only outside the host root: resolved
			// in the host root it is absent.
			outside := t.TempDir()
			mkdir(t, filepath.Join(outside, "fence-retirement"))
			mkdir(t, filepath.Join(r.hostRoot, "etc"))
			if err := os.Symlink(outside, filepath.Join(r.hostRoot, "etc/kubescape")); err != nil {
				t.Fatal(err)
			}
		}, false, nil},
		{"host path not checkable (ENOTDIR)", func(t *testing.T, r *NodeRecords) {
			if err := os.WriteFile(filepath.Join(r.hostRoot, "etc"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, true, unix.ENOTDIR},
		{"host root missing", func(t *testing.T, r *NodeRecords) {
			r.hostRoot = filepath.Join(r.hostRoot, "missing")
		}, true, unix.ENOENT},
		{"host root not absolute", func(t *testing.T, r *NodeRecords) {
			r.hostRoot = "host"
		}, true, errEnrollment},
		{"host root is / (same view)", func(t *testing.T, r *NodeRecords) {
			r.hostRoot = "/"
		}, false, nil},
		{"no host root", func(t *testing.T, r *NodeRecords) {
			// Present only on the would-be host: not consulted.
			mkdir(t, filepath.Join(r.hostRoot, fleetEnrollmentDir))
			r.hostRoot = ""
		}, false, nil},
		{"host path unreadable (EACCES)", func(t *testing.T, r *NodeRecords) {
			if os.Geteuid() == 0 {
				t.Skip("root bypasses directory permissions")
			}
			mkdir(t, filepath.Join(r.hostRoot, "etc/kubescape"))
			if err := os.Chmod(filepath.Join(r.hostRoot, "etc"), 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(filepath.Join(r.hostRoot, "etc"), 0o755) })
		}, true, unix.EACCES},
		{"container error is not masked by the host view", func(t *testing.T, r *NodeRecords) {
			if err := os.WriteFile(filepath.Join(r.base, "etc"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, true, unix.ENOTDIR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRecords(t)
			tc.setup(t, &r)
			managed, err := r.FleetManaged()
			if managed != tc.managed || (tc.err == nil) != (err == nil) ||
				(tc.err != nil && (!errors.Is(err, tc.err) || !errors.Is(err, errEnrollment))) {
				t.Fatalf("FleetManaged = %v, %v; want %v, %v", managed, err, tc.managed, tc.err)
			}
		})
	}
}

func TestHostNodeRecordsReadsHostRoot(t *testing.T) {
	host := t.TempDir()
	t.Setenv("HOST_ROOT", host)
	if got := HostNodeRecords(); got.hostRoot != host || got.base != "/" || got.owner != 0 {
		t.Fatalf("HostNodeRecords = %+v", got)
	}
	t.Setenv("HOST_ROOT", "")
	if got := HostNodeRecords(); got.hostRoot != "" {
		t.Fatalf("HostNodeRecords without HOST_ROOT = %+v", got)
	}
}

func TestLocalBootIDIsCanonical(t *testing.T) {
	boot, err := LocalBootID()
	if err != nil || !canonicalBootID(boot) {
		t.Fatalf("local boot ID %q: %v", boot, err)
	}
}
