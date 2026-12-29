// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

// Command bindings-measure is a test-only measurement of an enforce_exec
// product object on a disposable test machine: it loads (never attaches) the
// collection with verifier statistics and reports the load time, each
// program's verifier stats and stack frames (one per subprogram) and each
// map's kernel memory (fdinfo memlock).
// -bindings loads the product object with that binding count (1 to 32);
// without it the object loads with the count and map sizes it was compiled
// for.
// It never runs a program and never pins a map.
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

var (
	processedRe = regexp.MustCompile(`processed (\d+) insns \(limit (\d+)\) max_states_per_insn (\d+) total_states (\d+) peak_states (\d+)`)
	timeRe      = regexp.MustCompile(`verification time (\d+) usec`)
	// One frame size per subprogram, the entry program first.
	stackRe = regexp.MustCompile(`stack depth ([\d+]+)`)
)

// memlock reads the memlock line of fd's /proc/self/fdinfo entry.
func memlock(fd int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "memlock:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, fmt.Errorf("fd %d: no memlock", fd)
}

func run() error {
	object := flag.String("object", "", "object path")
	bindings := flag.Int("bindings", 0, "binding count to load the product object with (default: as compiled)")
	flag.Parse()
	if *object == "" {
		return fmt.Errorf("-object required")
	}
	spec, err := ebpf.LoadCollectionSpec(*object)
	if err != nil {
		return err
	}
	if *bindings != 0 {
		profile, err := fullruntime.SharedProductImages()[0].ProfileWithBindings(*bindings)
		if err != nil {
			return err
		}
		if err := fullruntime.SetSharedBindingCount(spec, profile); err != nil {
			return err
		}
	} else if v, routes := spec.Variables[fullruntime.SharedBindingCountConstant], spec.Maps["se_routes"]; v != nil && routes != nil {
		// As compiled: one route per binding. Unset, the count is 0.
		*bindings = int(routes.MaxEntries)
		if err := v.Set(routes.MaxEntries); err != nil {
			return err
		}
	}
	for name, m := range spec.Maps {
		if m.Pinning != ebpf.PinNone {
			return fmt.Errorf("map %s requests pinning", name)
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	start := time.Now()
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats, LogSizeStart: 1 << 16},
	})
	elapsed := time.Since(start)
	if err != nil {
		return fmt.Errorf("load failed: %w", err)
	}
	defer coll.Close()

	progs := make([]string, 0, len(coll.Programs))
	for name := range coll.Programs {
		progs = append(progs, name)
	}
	sort.Strings(progs)
	var progMem, maxInsns uint64
	for _, name := range progs {
		p := coll.Programs[name]
		insns := "?"
		if info, err := p.Info(); err == nil {
			if n, ok := info.VerifiedInstructions(); ok {
				insns = strconv.FormatUint(uint64(n), 10)
				maxInsns = max(maxInsns, uint64(n))
			}
		}
		stats := "stats ?"
		if m := processedRe.FindStringSubmatch(p.VerifierLog); m != nil {
			stats = fmt.Sprintf("processed=%s limit=%s max_states_per_insn=%s total_states=%s peak_states=%s", m[1], m[2], m[3], m[4], m[5])
		}
		usec := "?"
		if m := timeRe.FindStringSubmatch(p.VerifierLog); m != nil {
			usec = m[1]
		}
		stack := "?"
		if m := stackRe.FindStringSubmatch(p.VerifierLog); m != nil {
			stack = m[1]
		}
		mem, err := memlock(p.FD())
		if err != nil {
			return err
		}
		progMem += mem
		fmt.Printf("prog %-56s verified_insns=%s %s verify_usec=%s memlock=%d stack_depth=%s\n", name, insns, stats, usec, mem, stack)
	}

	maps := make([]string, 0, len(coll.Maps))
	for name := range coll.Maps {
		maps = append(maps, name)
	}
	sort.Strings(maps)
	var mapMem uint64
	for _, name := range maps {
		m := coll.Maps[name]
		mem, err := memlock(m.FD())
		if err != nil {
			return err
		}
		mapMem += mem
		fmt.Printf("map  %-56s type=%s key=%d value=%d max_entries=%d memlock=%d\n", name, m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries(), mem)
	}
	fmt.Printf("TOTAL bindings=%d programs=%d maps=%d load_ms=%d max_verified_insns=%d prog_memlock=%d map_memlock=%d\n",
		*bindings, len(progs), len(maps), elapsed.Milliseconds(), maxInsns, progMem, mapMem)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
