//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/validation"
)

// NodeEnrollmentDir holds the node-local, per-boot enrollment records written
// by the node-local provisioner (format 3). It is a host directory, expected
// on tmpfs; every file name carries the boot ID, so a record that survives a
// reboot is never read as the current boot's.
const NodeEnrollmentDir = "/run/kubescape/fence-enrollment-v1"

const (
	nodeEnrollmentFormat = 3
	maxNodeRecord        = 4096
	// The fleet-wide qualification enrollment lives here; see
	// readProtectedRecordWith.
	fleetEnrollmentDir = "/etc/kubescape/fence-retirement"
)

// ErrNodeEnrollmentAbsent reports that this boot has no node-local record.
// It is the only record error after which the fleet-wide enrollment is read.
var ErrNodeEnrollmentAbsent = errors.New("no node-local fence enrollment for this boot")

// NodeEnrollment is the node-local record of a graph the node-local
// provisioner created this boot. Node, Namespace and Release are diagnostics,
// not authority.
type NodeEnrollment struct {
	BootID                              string
	Node, Namespace, Release            string
	Birth, ObjectSHA256, ManifestSHA256 [32]byte
}

type nodeEnrollmentRecord struct {
	Format         int    `json:"format"`
	BootID         string `json:"bootID"`
	Node           string `json:"node"`
	Birth          string `json:"birth"`
	ObjectSHA256   string `json:"objectSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
	Namespace      string `json:"namespace"`
	Release        string `json:"release"`
}

// ValidNodeDiagnostics reports whether the diagnostic names fit the record:
// each is empty or a DNS-1123 name of the kind Kubernetes and Helm use.
func ValidNodeDiagnostics(node, namespace, release string) bool {
	return (node == "" || len(validation.IsDNS1123Subdomain(node)) == 0) &&
		(namespace == "" || len(validation.IsDNS1123Label(namespace)) == 0) &&
		(release == "" || len(release) <= 53 && len(validation.IsDNS1123Subdomain(release)) == 0)
}

func (e NodeEnrollment) encode() ([]byte, error) {
	if !canonicalBootID(e.BootID) || e.Birth == ([32]byte{}) || e.ObjectSHA256 == ([32]byte{}) ||
		e.ManifestSHA256 == ([32]byte{}) || !ValidNodeDiagnostics(e.Node, e.Namespace, e.Release) {
		return nil, fmt.Errorf("%w: incomplete node enrollment", errEnrollment)
	}
	raw, err := json.Marshal(nodeEnrollmentRecord{
		Format: nodeEnrollmentFormat, BootID: e.BootID, Node: e.Node,
		Birth: hex.EncodeToString(e.Birth[:]), ObjectSHA256: hex.EncodeToString(e.ObjectSHA256[:]),
		ManifestSHA256: hex.EncodeToString(e.ManifestSHA256[:]),
		Namespace:      e.Namespace, Release: e.Release,
	})
	if err != nil || len(raw) > maxNodeRecord {
		return nil, fmt.Errorf("%w: unencodable node enrollment", errEnrollment)
	}
	return raw, nil
}

func decodeNodeEnrollment(raw []byte) (NodeEnrollment, error) {
	var rec nodeEnrollmentRecord
	if !decodeEnrollmentJSON(raw, &rec, maxNodeRecord) || rec.Format != nodeEnrollmentFormat ||
		!canonicalBootID(rec.BootID) || !ValidNodeDiagnostics(rec.Node, rec.Namespace, rec.Release) {
		return NodeEnrollment{}, fmt.Errorf("%w: invalid node enrollment record", errEnrollment)
	}
	graph, ok := parseGraphEnrollment(rec.BootID, graphEnrollmentRecord{
		Birth: rec.Birth, ObjectSHA256: rec.ObjectSHA256, ManifestSHA256: rec.ManifestSHA256})
	if !ok {
		return NodeEnrollment{}, fmt.Errorf("%w: incomplete node enrollment graph", errEnrollment)
	}
	return NodeEnrollment{BootID: rec.BootID, Node: rec.Node, Namespace: rec.Namespace, Release: rec.Release,
		Birth: graph.birth, ObjectSHA256: graph.objectSHA256, ManifestSHA256: graph.manifestSHA256}, nil
}

// NodeRecords is the node-local record directory. Only HostNodeRecords names
// the production directory; tests in this package use a private base.
type NodeRecords struct {
	base  string
	owner uint32
	// hostRoot, when set, is where the host's root is mounted; FleetManaged
	// also checks the fleet directory there.
	hostRoot string
}

// HostNodeRecords is NodeEnrollmentDir on the host, owned by root. When
// HOST_ROOT names the host root (node-agent mounts it at /host and does not
// mount the fleet directory), FleetManaged also checks the host's view.
func HostNodeRecords() NodeRecords {
	return NodeRecords{base: "/", owner: 0, hostRoot: os.Getenv("HOST_ROOT")}
}

func nodeEnrollmentName(boot string) string { return "enrollment-" + boot + ".json" }

// The record directory, each of its ancestors below base, and each record
// must be owned by the owner and not group/other writable. Exact modes are
// not required: kubelet's DirectoryOrCreate creates 0755 directories.
func (r NodeRecords) trusted(st unix.Stat_t, kind uint32) bool {
	return st.Uid == r.owner && st.Mode&unix.S_IFMT == kind && st.Mode&0o022 == 0
}

// openDir walks base and the fixed components without following symlinks.
// With create, a missing component is created 0700. A missing component
// without create is ErrNodeEnrollmentAbsent.
func (r NodeRecords) openDir(create bool) (int, error) {
	if r.base == "" || !filepath.IsAbs(r.base) {
		return -1, fmt.Errorf("%w: invalid node record base", errEnrollment)
	}
	fd, err := unix.Open(r.base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: open node record base: %w", errEnrollment, err)
	}
	if err := r.checkDir(fd); err != nil {
		unix.Close(fd)
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(NodeEnrollmentDir, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if errors.Is(err, unix.ENOENT) && create {
			if err = unix.Mkdirat(fd, part, 0o700); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			}
		}
		unix.Close(fd)
		if errors.Is(err, unix.ENOENT) {
			return -1, ErrNodeEnrollmentAbsent
		}
		if err != nil {
			return -1, fmt.Errorf("%w: open node record directory %q: %w", errEnrollment, part, err)
		}
		if err := r.checkDir(next); err != nil {
			unix.Close(next)
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func (r NodeRecords) checkDir(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: stat node record directory: %w", errEnrollment, err)
	}
	if !r.trusted(st, unix.S_IFDIR) {
		return fmt.Errorf("%w: untrusted node record directory", errEnrollment)
	}
	return nil
}

// readFile returns ErrNodeEnrollmentAbsent only for a missing file.
func (r NodeRecords) readFile(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrNodeEnrollmentAbsent
	}
	if err != nil {
		return nil, fmt.Errorf("%w: open node record: %w", errEnrollment, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: stat node record: %w", errEnrollment, err)
	}
	if !r.trusted(st, unix.S_IFREG) || st.Size <= 0 || st.Size > maxNodeRecord {
		return nil, fmt.Errorf("%w: untrusted node record", errEnrollment)
	}
	value := make([]byte, maxNodeRecord+1)
	n := 0
	for n < len(value) {
		count, err := unix.Read(fd, value[n:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: read node record: %w", errEnrollment, err)
		}
		if count == 0 {
			break
		}
		n += count
	}
	if n == 0 || n > maxNodeRecord {
		return nil, fmt.Errorf("%w: node record size", errEnrollment)
	}
	return value[:n], nil
}

// Enrollment reads this boot's record. The returned bytes are exactly the
// decoded record; their digest is the record's authority digest.
func (r NodeRecords) Enrollment(boot string) (NodeEnrollment, []byte, error) {
	if !canonicalBootID(boot) {
		return NodeEnrollment{}, nil, errNode
	}
	dir, err := r.openDir(false)
	if err != nil {
		return NodeEnrollment{}, nil, err
	}
	defer unix.Close(dir)
	raw, err := r.readFile(dir, nodeEnrollmentName(boot))
	if err != nil {
		return NodeEnrollment{}, nil, err
	}
	got, err := decodeNodeEnrollment(raw)
	if err != nil {
		return NodeEnrollment{}, nil, err
	}
	if got.BootID != boot {
		return NodeEnrollment{}, nil, errNode
	}
	return got, raw, nil
}

// FleetManaged reports whether the fleet-wide qualification enrollment
// directory exists, in this process's view or, when hostRoot is set, in the
// host's. Either one present counts. Anything but a clean ENOENT counts as
// present, with the error.
func (r NodeRecords) FleetManaged() (bool, error) {
	var st unix.Stat_t
	err := unix.Lstat(filepath.Join(r.base, fleetEnrollmentDir), &st)
	switch {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return true, fmt.Errorf("%w: fleet enrollment directory: %w", errEnrollment, err)
	default:
		return true, nil
	}
	if r.hostRoot == "" || filepath.Clean(r.hostRoot) == "/" {
		return false, nil
	}
	return hostFleetManaged(r.hostRoot)
}

// hostFleetManaged checks fleetEnrollmentDir below the host root. Symlinks
// are resolved as on the host (RESOLVE_IN_ROOT), so a host symlink never
// resolves into this process's view; the last component is not followed.
func hostFleetManaged(hostRoot string) (bool, error) {
	if !filepath.IsAbs(hostRoot) {
		return true, fmt.Errorf("%w: host fleet enrollment directory: HOST_ROOT %q is not absolute", errEnrollment, hostRoot)
	}
	root, err := unix.Open(hostRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return true, fmt.Errorf("%w: host fleet enrollment directory: open host root: %w", errEnrollment, err)
	}
	defer unix.Close(root)
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	for attempt := 0; ; attempt++ {
		fd, err := unix.Openat2(root, strings.TrimPrefix(fleetEnrollmentDir, "/"), how)
		switch {
		case err == nil:
			unix.Close(fd)
			return true, nil
		case errors.Is(err, unix.ENOENT):
			return false, nil
		case (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR)) && attempt < 3:
			continue
		default:
			return true, fmt.Errorf("%w: host fleet enrollment directory: %w", errEnrollment, err)
		}
	}
}

// LocalBootID reads this boot's ID in canonical form.
func LocalBootID() (string, error) {
	raw, err := readRetirementProjection(localBootPath, 64)
	boot := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !canonicalBootID(boot) {
		return "", errNode
	}
	return boot, nil
}

// ReadDesignatedEnrollment selects the designated start's enrollment: this
// boot's node-local record when one exists, otherwise the fleet-wide
// qualification enrollment (ReadStartupEnrollment). A node with both is
// refused, and any record error other than absence never falls through to
// the fleet path.
func ReadDesignatedEnrollment(ctx context.Context) (StartupEnrollment, error) {
	return designatedEnrollmentWith(ctx, HostNodeRecords(), LocalBootID, ReadStartupEnrollment)
}

func designatedEnrollmentWith(ctx context.Context, records NodeRecords, boot func() (string, error), fleet func(context.Context) (StartupEnrollment, error)) (StartupEnrollment, error) {
	if ctx == nil || boot == nil || fleet == nil {
		return StartupEnrollment{}, errEnrollment
	}
	if err := ctx.Err(); err != nil {
		return StartupEnrollment{}, err
	}
	local, err := boot()
	if err != nil {
		return StartupEnrollment{}, err
	}
	got, raw, err := records.Enrollment(local)
	if errors.Is(err, ErrNodeEnrollmentAbsent) {
		return fleet(ctx)
	}
	if err != nil {
		return StartupEnrollment{}, err
	}
	managed, err := records.FleetManaged()
	if err != nil {
		return StartupEnrollment{}, fmt.Errorf("%w: check for a fleet enrollment beside the node-local one: %w", errEnrollment, err)
	}
	if managed {
		return StartupEnrollment{}, fmt.Errorf("%w: node has both a node-local and a fleet enrollment", errEnrollment)
	}
	if err := ctx.Err(); err != nil {
		return StartupEnrollment{}, err
	}
	return StartupEnrollment{BootID: got.BootID, Birth: got.Birth, ObjectSHA256: got.ObjectSHA256,
		ManifestSHA256: got.ManifestSHA256, AuthoritySHA256: sha256.Sum256(raw)}, nil
}
