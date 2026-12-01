// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// This userspace envelope is separate from the sealed BPF ABI manifest.
// Legacy decoders do not recognize these fields. Production opt-in needs
// a distinct graph directory, exact compatibility checks, and frozen
// publication under the existing pin-parent lock.
const graphManifestFormat = 1

type graphGeneration [32]byte

type graphManifest struct {
	GraphFormat int              `json:"graphFormat"`
	Generation  string           `json:"generation"`
	Fence       fencePinManifest `json:"fence"`
}

// Only pristine creation may call newGraphManifest. Reopening must decode
// the frozen receipt, never mint a new identifier for an existing graph.
func newGraphManifest(fence fencePinManifest) (graphManifest, error) {
	var id graphGeneration
	if _, err := rand.Read(id[:]); err != nil {
		return graphManifest{}, fmt.Errorf("generate fence graph identity: %w", err)
	}
	m := graphManifest{GraphFormat: graphManifestFormat, Generation: hex.EncodeToString(id[:]), Fence: fence}
	if _, err := m.birthID(); err != nil {
		return graphManifest{}, err
	}
	return m, nil
}

// birthID validates the envelope identity; it does not attest any opened
// maps/links or contribute authority to lift a fence.
func (m graphManifest) birthID() (graphGeneration, error) {
	if m.GraphFormat != graphManifestFormat || m.Fence.Format != fencePinFormat ||
		m.Fence.BootID == "" || len(m.Generation) != 64 {
		return graphGeneration{}, fmt.Errorf("unexpected fence graph manifest format or identity")
	}
	raw, err := hex.DecodeString(m.Generation)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != m.Generation || graphGeneration(raw) == (graphGeneration{}) {
		return graphGeneration{}, fmt.Errorf("invalid fence graph generation")
	}
	return graphGeneration(raw), nil
}

func (m graphManifest) encode() ([]byte, error) {
	if _, err := m.birthID(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(b) > fenceManifestSize {
		return nil, fmt.Errorf("fence graph manifest exceeds %d bytes", fenceManifestSize)
	}
	value := make([]byte, fenceManifestSize)
	copy(value, b)
	return value, nil
}

func decodeGraphManifest(value []byte) (graphManifest, error) {
	var m graphManifest
	if len(value) != fenceManifestSize {
		return m, fmt.Errorf("invalid fence graph manifest size")
	}
	if err := json.Unmarshal(bytes.TrimRight(value, "\x00"), &m); err != nil {
		return graphManifest{}, fmt.Errorf("decode fence graph manifest: %w", err)
	}
	// Exact re-encoding rejects duplicate, unknown, alternate-case fields,
	// noncanonical padding/content, and ambiguous nested manifest shapes.
	encoded, err := m.encode()
	if err != nil || !bytes.Equal(encoded, value) {
		return graphManifest{}, fmt.Errorf("invalid or noncanonical fence graph manifest")
	}
	return m, nil
}
