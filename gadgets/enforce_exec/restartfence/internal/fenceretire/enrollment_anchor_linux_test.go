//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

type fakeAnchor struct {
	t              *testing.T
	payload        []byte
	basename       string
	opened, closed int
	fail           string
	mutate         func(int, *unix.Stat_t)
	writable       bool
	interrupted    bool
	reads          int
}

func (f *fakeAnchor) syscalls() anchorSyscalls {
	return anchorSyscalls{
		openat: func(parent int, name string, flags int, mode uint32) (int, error) {
			i := f.opened
			wantParent := unix.AT_FDCWD
			if i > 0 {
				wantParent = 99 + i
			}
			wantFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
			if i < 4 {
				wantFlags |= unix.O_DIRECTORY
			} else {
				wantFlags |= unix.O_NONBLOCK
			}
			basename := f.basename
			if basename == "" {
				basename = "authority.json"
			}
			if i >= 5 || parent != wantParent || name != []string{"/", "etc", "kubescape", "fence-retirement", basename}[i] || flags != wantFlags || mode != 0 {
				f.t.Fatalf("unexpected anchor open: parent=%d name=%q flags=%d mode=%d", parent, name, flags, mode)
			}
			if f.fail == fmt.Sprintf("open%d", i) {
				return -1, errors.New("sensitive path")
			}
			f.opened++
			return 100 + i, nil
		},
		fstat: func(fd int, st *unix.Stat_t) error {
			if f.fail == fmt.Sprintf("stat%d", fd-100) {
				return errors.New("sensitive metadata")
			}
			st.Mode = unix.S_IFDIR | 0755
			if fd == 104 {
				st.Mode = unix.S_IFREG | 0644
				st.Size = int64(len(f.payload))
			}
			if f.mutate != nil {
				f.mutate(fd, st)
			}
			return nil
		},
		fstatfs: func(fd int, st *unix.Statfs_t) error {
			if fd != 104 {
				f.t.Fatalf("statfs of wrong FD %d", fd)
			}
			if f.fail == "statfs" {
				return errors.New("sensitive mount")
			}
			if !f.writable {
				st.Flags = unix.ST_RDONLY
			}
			return nil
		},
		read: func(fd int, p []byte) (int, error) {
			if fd != 104 {
				f.t.Fatalf("read of wrong FD %d", fd)
			}
			f.reads++
			if f.fail == "read" {
				return 0, errors.New("sensitive content")
			}
			if f.interrupted {
				f.interrupted = false
				return 0, unix.EINTR
			}
			// Short reads exercise accumulation without a second pathname lookup.
			if len(p) > 113 {
				p = p[:113]
			}
			n := copy(p, f.payload)
			f.payload = f.payload[n:]
			return n, nil
		},
		close: func(fd int) error {
			want := 100 + f.opened - 1 - f.closed
			if fd != want {
				f.t.Fatalf("close FD=%d want %d", fd, want)
			}
			f.closed++
			return nil
		},
	}
}

func TestRetirementSelectorProtectedPathHasNoFallback(t *testing.T) {
	for _, mode := range []string{"exact", "missing", "writable mount", "oversize", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			want := bytes.Repeat([]byte{'s'}, maxSelectorRecord)
			f := fakeAnchor{t: t, basename: "retirement-selector.json", payload: bytes.Clone(want)}
			switch mode {
			case "missing":
				f.fail = "open4"
			case "writable mount":
				f.writable = true
			case "oversize":
				f.payload = append(f.payload, 'x')
			case "symlink":
				f.mutate = func(fd int, v *unix.Stat_t) {
					if fd == 104 {
						v.Mode = unix.S_IFLNK | 0777
					}
				}
			}
			raw, err := readProtectedRecordWith(f.syscalls(), protectedRetirementSelector)
			if mode == "exact" {
				if err != nil || !bytes.Equal(raw, want) {
					t.Fatalf("exact protected read failed: %v", err)
				}
			} else if !errors.Is(err, errEnrollment) || raw != nil {
				t.Fatalf("unsafe selector yielded %d bytes or success: %v", len(raw), err)
			}
			if f.opened != f.closed {
				t.Fatal("protected reader leaked a descriptor")
			}
		})
	}
}

func TestEnrollmentAnchorExactBytes(t *testing.T) {
	for _, n := range []int{1, 4096} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			want := bytes.Repeat([]byte{'x'}, n)
			f := fakeAnchor{t: t, payload: bytes.Clone(want), interrupted: true}
			got, err := readEnrollmentAnchorWith(f.syscalls())
			if err != nil || !bytes.Equal(got, want) || f.opened != 5 || f.closed != 5 {
				t.Fatalf("read=%d err=%v opened=%d closed=%d", len(got), err, f.opened, f.closed)
			}
		})
	}
}

func TestEnrollmentAnchorRefuses(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*fakeAnchor)
	}{
		{"empty", func(f *fakeAnchor) { f.payload = nil }},
		{"oversize-stat", func(f *fakeAnchor) { f.payload = make([]byte, 4097) }},
		{"oversize-read", func(f *fakeAnchor) {
			f.payload = make([]byte, 4097)
			f.mutate = func(fd int, st *unix.Stat_t) {
				if fd == 104 {
					st.Size = 1
				}
			}
		}},
		{"negative-size", func(f *fakeAnchor) {
			f.mutate = func(fd int, st *unix.Stat_t) {
				if fd == 104 {
					st.Size = -1
				}
			}
		}},
		{"writable-mount", func(f *fakeAnchor) { f.writable = true }},
	}
	for _, stage := range []string{"open0", "open1", "open2", "open3", "open4", "stat0", "stat1", "stat2", "stat3", "stat4", "statfs", "read"} {
		cases = append(cases, struct {
			name      string
			configure func(*fakeAnchor)
		}{stage, func(f *fakeAnchor) { f.fail = stage }})
	}
	for fd := 100; fd <= 104; fd++ {
		for _, fault := range []string{"nonroot", "group-write", "world-write", "symlink", "fifo"} {
			cases = append(cases, struct {
				name      string
				configure func(*fakeAnchor)
			}{fmt.Sprintf("%d-%s", fd, fault), func(f *fakeAnchor) {
				f.mutate = func(actual int, st *unix.Stat_t) {
					if actual != fd {
						return
					}
					switch fault {
					case "nonroot":
						st.Uid = 1000
					case "group-write":
						st.Mode |= 0020
					case "world-write":
						st.Mode |= 0002
					case "symlink":
						st.Mode = unix.S_IFLNK | 0755
					case "fifo":
						st.Mode = unix.S_IFIFO | 0600
					}
				}
			}})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeAnchor{t: t, payload: []byte("authority")}
			tc.configure(&f)
			got, err := readEnrollmentAnchorWith(f.syscalls())
			if got != nil || err != errEnrollment || f.closed != f.opened { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
				t.Fatalf("data=%q err=%v closed=%d opened=%d", got, err, f.closed, f.opened)
			}
			if tc.name != "read" && tc.name != "empty" && tc.name != "oversize-read" && f.reads != 0 {
				t.Fatalf("read before authorization: %d", f.reads)
			}
		})
	}
}
