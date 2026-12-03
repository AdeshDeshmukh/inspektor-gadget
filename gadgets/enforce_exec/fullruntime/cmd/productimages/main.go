// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

// Command productimages packages the shared product objects that
// build-product.sh wrote, one directory per architecture
// (OBJECTS/<arch>/<profile>.bpf.o for amd64 and arm64; stage 1: one CO-RE
// object per profile and architecture for every kernel), into an OCI image
// layout: one kernel-neutral image per profile
// (fullruntime.BuildSharedProductImage), an index over one manifest per
// architecture, tagged with its local reference enforce-exec-shared:<profile>,
// and fails unless every manifest and index digest equals
// fullruntime.SharedProductImagePins. It prints one OK or FAIL line per
// image with the built digests (a FAIL line also the pinned ones), so a pin
// rotation reads the new digests from its output. With -json it writes one
// entry per built image: {profile, image, platforms: [{arch, objectSha256,
// manifestDigest}], indexDigest}.
//
// Usage: productimages [-json FILE] -objects DIR -layout DIR
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"oras.land/oras-go/v2/content/oci"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

type platform struct {
	Arch           string `json:"arch"`
	ObjectSHA256   string `json:"objectSha256"`
	ManifestDigest string `json:"manifestDigest"`
}

type entry struct {
	Profile     string     `json:"profile"`
	Image       string     `json:"image"`
	Platforms   []platform `json:"platforms"`
	IndexDigest string     `json:"indexDigest"`
}

// manifests formats the per-architecture manifest digests of platforms.
func manifests(platforms []fullruntime.SharedProductImagePlatform) string {
	var out []string
	for _, p := range platforms {
		out = append(out, p.Arch+" "+p.ManifestDigest)
	}
	return strings.Join(out, " ")
}

func main() {
	objects := flag.String("objects", "", "directory with the product objects, one build-product.sh OUTDIR per architecture: DIR/amd64, DIR/arm64")
	layout := flag.String("layout", "", "OCI image layout directory to write")
	out := flag.String("json", "", "write the built images as JSON to this file")
	flag.Parse()
	if *objects == "" || *layout == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(context.Background(), *objects, *layout, *out); err != nil {
		fmt.Fprintf(os.Stderr, "productimages: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, objects, layout, out string) error {
	store, err := oci.New(layout)
	if err != nil {
		return err
	}
	pins := fullruntime.SharedProductImagePins()
	if len(pins) == 0 {
		return fmt.Errorf("no product image pins")
	}
	var built []entry
	fail := false
	for _, pin := range pins {
		elfs := map[string][]byte{}
		for _, p := range pin.Platforms {
			path := filepath.Join(objects, p.Arch, pin.Profile+".bpf.o")
			elf, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			elfs[p.Arch] = elf
		}
		got, err := fullruntime.BuildSharedProductImage(ctx, store, elfs, pin.Profile)
		switch {
		case errors.Is(err, fullruntime.ErrSharedProductImageMismatch):
			fmt.Printf("FAIL %s manifests %s index %s, pinned %s %s\n", got.Image, manifests(got.Platforms), got.IndexDigest, manifests(pin.Platforms), pin.IndexDigest)
			fail = true
		case err != nil:
			return fmt.Errorf("%s: %w", pin.Profile, err)
		default:
			fmt.Printf("OK   %s manifests %s index %s\n", got.Image, manifests(got.Platforms), got.IndexDigest)
		}
		e := entry{Profile: got.Profile, Image: got.Image, IndexDigest: got.IndexDigest}
		for _, p := range got.Platforms {
			e.Platforms = append(e.Platforms, platform{p.Arch, p.ObjectSHA256, p.ManifestDigest})
		}
		built = append(built, e)
	}
	if out != "" {
		data, err := json.MarshalIndent(built, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
			return err
		}
	}
	if fail {
		return fmt.Errorf("built image digests differ from fullruntime.SharedProductImagePins")
	}
	return nil
}
