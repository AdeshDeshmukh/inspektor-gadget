//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import "golang.org/x/sys/unix"

// The authority is independent of the caller's projected enrollment payload.
// Read-only mount and ownership checks do not establish mount/admission custody;
// the deployment must independently establish that custody before use.
func readEnrollmentAnchor() ([]byte, error) {
	return readEnrollmentAnchorWith(protectedRecordSyscalls())
}

func protectedRecordSyscalls() anchorSyscalls {
	return anchorSyscalls{
		openat: unix.Openat, fstat: unix.Fstat, fstatfs: unix.Fstatfs,
		read: unix.Read, close: unix.Close, statat: unix.Fstatat,
	}
}

// A syscall seam keeps tests from opening the real trust path. It supplies no
// alternative production path or configurable authority source.
type anchorSyscalls struct {
	openat  func(int, string, int, uint32) (int, error)
	fstat   func(int, *unix.Stat_t) error
	fstatfs func(int, *unix.Statfs_t) error
	read    func(int, []byte) (int, error)
	close   func(int) error
	statat  func(int, string, *unix.Stat_t, int) error
}

const protectedProvisionRecord = "provision.json"
const protectedAuthorityRecord = "authority.json"
const protectedRetirementSelector = "retirement-selector.json"

func readEnrollmentAnchorWith(s anchorSyscalls) ([]byte, error) {
	return readProtectedRecordWith(s, protectedAuthorityRecord)
}

func readRetirementSelector() ([]byte, error) {
	return readProtectedRecordWith(protectedRecordSyscalls(), protectedRetirementSelector)
}

func readProtectedRecordWith(s anchorSyscalls, name string) ([]byte, error) {
	limit := maxAuthorityRecord
	switch name {
	case protectedAuthorityRecord, protectedProvisionRecord:
	case protectedRetirementSelector:
		limit = maxSelectorRecord
	default:
		return nil, errEnrollment
	}
	parent := unix.AT_FDCWD
	for _, component := range []string{"/", "etc", "kubescape", "fence-retirement"} {
		fd, err := s.openat(parent, component, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, errEnrollment
		}
		defer s.close(fd)
		var st unix.Stat_t
		if s.fstat(fd, &st) != nil || !trustedAnchorMetadata(st, unix.S_IFDIR) {
			return nil, errEnrollment
		}
		parent = fd
	}
	fd, err := s.openat(parent, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errEnrollment
	}
	defer s.close(fd)
	var st unix.Stat_t
	if s.fstat(fd, &st) != nil || !trustedAnchorMetadata(st, unix.S_IFREG) || st.Size < 0 || st.Size > int64(limit) {
		return nil, errEnrollment
	}
	var fs unix.Statfs_t
	// Linux fstatfs reports the opened file's mount flags, including ST_RDONLY
	// for a read-only mount (not merely filesystem capability or file mode).
	if s.fstatfs(fd, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return nil, errEnrollment
	}
	if name == protectedProvisionRecord {
		// Bootstrap cannot override even an unreadable, incomplete, or
		// dangling installed authority anchor at the same protected root.
		if s.fstatfs(parent, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 || s.statat == nil ||
			s.statat(parent, protectedAuthorityRecord, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return nil, errEnrollment
		}
	}
	value := make([]byte, limit+1)
	n := 0
	for n < len(value) {
		count, err := s.read(fd, value[n:])
		if err == unix.EINTR {
			continue
		}
		if err != nil || count < 0 || count > len(value)-n {
			return nil, errEnrollment
		}
		if count == 0 {
			break
		}
		n += count
	}
	if n == 0 || n > limit {
		return nil, errEnrollment
	}
	return value[:n], nil
}

func trustedAnchorMetadata(st unix.Stat_t, kind uint32) bool {
	return st.Uid == 0 && st.Mode&unix.S_IFMT == kind && st.Mode&0022 == 0
}
