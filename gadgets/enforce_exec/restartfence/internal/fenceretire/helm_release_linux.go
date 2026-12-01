//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	helmSecretType = "helm.sh/release.v1"
	maxReleaseBlob = 1 << 20 // Kubernetes Secret data ceiling.
	maxReleaseJSON = 16 << 20
)

type secretReader interface {
	Get(context.Context, string, metav1.GetOptions) (*corev1.Secret, error)
}

type releaseSnapshot struct {
	readback
	resourceVersion string
}

// readHelmFields is scoped to the Secrets client for the independently
// enrolled namespace. It does not authenticate the client or prove who
// wrote the storage record; those are constraints on the caller.
func readHelmFields(ctx context.Context, source secretReader, want enrollment) (releaseSnapshot, error) {
	return readHelmRecord(ctx, source, want, nil)
}

// requiredHooks comes from the independently enrolled fleet. When present,
// both samples must attest every fixed Job in this exact storage revision.
func readHelmRecord(ctx context.Context, source secretReader, want enrollment, requiredHooks map[string][32]byte) (releaseSnapshot, error) {
	if want.namespace == "" || want.release == "" || want.releaseUID == "" ||
		want.revision <= 0 || want.hook == "" || source == nil {
		return releaseSnapshot{}, errEnrollment
	}
	if err := ctx.Err(); err != nil {
		return releaseSnapshot{}, err
	}
	// Unset ResourceVersion requests Most Recent, not the Any cache read.
	key := fmt.Sprintf("sh.helm.release.v1.%s.v%d", want.release, want.revision)
	obj, err := source.Get(ctx, key, metav1.GetOptions{})
	if err != nil {
		// Do not retain or print API bodies for this particular object.
		return releaseSnapshot{}, fmt.Errorf("%w: cannot read exact Helm storage Secret", errRelease)
	}
	if obj == nil || obj.Namespace != want.namespace || obj.Name != key ||
		string(obj.UID) != want.releaseUID || obj.ResourceVersion == "" ||
		obj.DeletionTimestamp != nil || obj.Type != helmSecretType {
		return releaseSnapshot{}, fmt.Errorf("%w: mismatched Helm storage Secret", errRelease)
	}

	got, ok := decodeReleaseFields(obj.Data["release"], want.hook, requiredHooks)
	if !ok || got.namespace != want.namespace || got.release != want.release || got.revision != want.revision ||
		got.manifestDigest != want.manifestDigest {
		return releaseSnapshot{}, fmt.Errorf("%w: malformed or mismatched enrolled Helm release", errRelease)
	}
	if err := ctx.Err(); err != nil {
		return releaseSnapshot{}, err
	}
	got.releaseUID = string(obj.UID)
	return releaseSnapshot{readback: got, resourceVersion: obj.ResourceVersion}, nil
}

func releaseJSON(blob []byte) ([]byte, bool) {
	if len(blob) == 0 || len(blob) > maxReleaseBlob || bytes.IndexAny(blob, "\r\n") >= 0 {
		return nil, false
	}
	compressed := make([]byte, base64.StdEncoding.DecodedLen(len(blob)))
	n, err := base64.StdEncoding.Strict().Decode(compressed, blob)
	if err != nil {
		return nil, false
	}
	r := bytes.NewReader(compressed[:n])
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, false // Only modern Secret storage; no legacy raw JSON fallback.
	}
	defer z.Close()
	z.Multistream(false)
	raw, err := io.ReadAll(io.LimitReader(z, maxReleaseJSON+1))
	return raw, err == nil && len(raw) <= maxReleaseJSON && r.Len() == 0
}

// projectObject reads exactly one JSON object and only retains selected fields.
// Helm's producer emits exact field spellings. Reject duplicate members and
// case-insensitive aliases of protected names rather than silently selecting
// a different value than an ordinary Go JSON reader would select.
func projectObject(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, false
	}
	seen := make(map[string]bool)
	fields := make(map[string]json.RawMessage, len(names))
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return nil, false
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		for _, name := range names {
			if strings.EqualFold(key, name) {
				if key != name {
					return nil, false
				}
				fields[name] = value
				break
			}
		}
	}
	t, err = d.Token()
	if err != nil || t != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	return fields, err == io.EOF
}

func decodeReleaseFields(blob []byte, hookName string, requiredHooks map[string][32]byte) (readback, bool) {
	var got readback
	raw, ok := releaseJSON(blob)
	if !ok {
		return got, false
	}
	m, ok := projectObject(raw, "name", "namespace", "version", "info", "hooks")
	if !ok || json.Unmarshal(m["name"], &got.release) != nil ||
		json.Unmarshal(m["namespace"], &got.namespace) != nil ||
		json.Unmarshal(m["version"], &got.revision) != nil {
		return readback{}, false
	}
	info, ok := projectObject(m["info"], "status")
	if !ok || json.Unmarshal(info["status"], &got.releaseStatus) != nil || got.releaseStatus == "" {
		return readback{}, false
	}
	var hooks []json.RawMessage
	if json.Unmarshal(m["hooks"], &hooks) != nil {
		return readback{}, false
	}
	found := false
	seen := make(map[string]bool, len(requiredHooks))
	for _, item := range hooks {
		hook, ok := projectObject(item, "name", "kind", "events", "manifest", "last_run")
		var name string
		if !ok || json.Unmarshal(hook["name"], &name) != nil || name == "" {
			return readback{}, false
		}
		expected, required := requiredHooks[name]
		if !required && name != hookName {
			continue
		}
		digest, preDeleteOnly, ok := decodeHookDefinition(hook)
		if !ok {
			return readback{}, false
		}
		if required {
			if seen[name] || !preDeleteOnly || expected != digest {
				return readback{}, false
			}
			seen[name] = true
		}
		if name == hookName {
			if found || !decodeHookExecution(hook["last_run"], &got) {
				return readback{}, false
			}
			found, got.hook = true, name
			got.manifestDigest, got.preDeleteOnly = digest, preDeleteOnly
		}
	}
	return got, found && len(seen) == len(requiredHooks)
}

func decodeHookDefinition(hook map[string]json.RawMessage) (digest [32]byte, preDeleteOnly, ok bool) {
	var kind, manifest string
	var events []string
	if json.Unmarshal(hook["kind"], &kind) != nil || kind != "Job" ||
		json.Unmarshal(hook["manifest"], &manifest) != nil || manifest == "" ||
		json.Unmarshal(hook["events"], &events) != nil {
		return digest, false, false
	}
	return sha256.Sum256([]byte(manifest)), len(events) == 1 && events[0] == "pre-delete", true
}

func decodeHookExecution(raw []byte, got *readback) bool {
	last, ok := projectObject(raw, "phase", "started_at", "completed_at")
	if !ok || json.Unmarshal(last["phase"], &got.hookPhase) != nil || got.hookPhase == "" ||
		json.Unmarshal(last["started_at"], &got.hookStarted) != nil {
		return false
	}
	// The Helm Time wrapper serializes its zero value as an empty
	// string. The still-running state requires no completion time.
	if completed, exists := last["completed_at"]; exists && !bytes.Equal(completed, []byte(`""`)) {
		if json.Unmarshal(completed, &got.hookCompleted) != nil {
			return false
		}
	}
	got.hookStarted = got.hookStarted.UTC()
	got.hookCompleted = got.hookCompleted.UTC()
	return true
}
