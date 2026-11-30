//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type getHelmSecret func(context.Context, string, metav1.GetOptions) (*corev1.Secret, error)

func (get getHelmSecret) Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.Secret, error) {
	return get(ctx, name, opts)
}

const helmPayload = `{
 "name":"node-policy",
 "namespace":"fence-system",
 "version":3,
 "info":{"status":"uninstalling","description":"not used"},
 "config":{"arbitrary":"private values"},
 "hooks":[
   {"name":"unrelated","kind":"Secret"},
   {"name":"node-policy-retire-node-a","kind":"Job",
    "manifest":"exact enrolled Helm hook manifest",
    "events":["pre-delete"],
    "last_run":{
      "phase":"Running",
      "started_at":"2023-11-15T03:58:20+05:45",
      "completed_at":""
    }}
 ]
}`

func gzipBytes(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func helmSecret(t *testing.T, want enrollment, payload string) *corev1.Secret {
	t.Helper()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("sh.helm.release.v1.%s.v%d", want.release, want.revision), Namespace: want.namespace,
			UID: types.UID(want.releaseUID), ResourceVersion: "42",
		},
		Type: helmSecretType,
		Data: map[string][]byte{"release": []byte(base64.StdEncoding.EncodeToString(gzipBytes(t, payload)))},
	}
}

func getter(t *testing.T, obj *corev1.Secret) secretReader {
	t.Helper()
	return getHelmSecret(func(_ context.Context, name string, opts metav1.GetOptions) (*corev1.Secret, error) {
		if name != "sh.helm.release.v1.node-policy.v3" || opts != (metav1.GetOptions{}) {
			t.Fatalf("unexpected release request: %q %#v", name, opts)
		}
		return obj, nil
	})
}

func TestReadHelmFieldsExact(t *testing.T) {
	want, expected, _ := exactIntent()
	got, err := readHelmFields(t.Context(), getter(t, helmSecret(t, want, helmPayload)), want)
	if err != nil {
		t.Fatal(err)
	}
	if got.namespace != expected.namespace || got.release != expected.release || got.releaseUID != expected.releaseUID ||
		got.revision != expected.revision || got.releaseStatus != expected.releaseStatus ||
		got.hook != expected.hook || got.hookPhase != expected.hookPhase || !got.preDeleteOnly ||
		got.manifestDigest != expected.manifestDigest || !got.hookStarted.Equal(expected.hookStarted) ||
		!got.hookCompleted.IsZero() || got.jobUID != "" || got.nodeUID != "" || got.resourceVersion != "42" {
		t.Fatalf("wrong Helm projection: %+v", got)
	}
}

func TestReadHelmFieldsRejectsBadObject(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*corev1.Secret)
	}{
		{"same name recreated", func(o *corev1.Secret) { o.UID = "new-uid" }},
		{"wrong name", func(o *corev1.Secret) { o.Name += "-wrong" }},
		{"wrong namespace", func(o *corev1.Secret) { o.Namespace = "default" }},
		{"wrong type", func(o *corev1.Secret) { o.Type = corev1.SecretTypeOpaque }},
		{"no resource version", func(o *corev1.Secret) { o.ResourceVersion = "" }},
		{"deleting", func(o *corev1.Secret) { now := metav1.Now(); o.DeletionTimestamp = &now }},
		{"missing payload", func(o *corev1.Secret) { o.Data = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, _, _ := exactIntent()
			obj := helmSecret(t, want, helmPayload)
			tc.change(obj)
			got, err := readHelmFields(t.Context(), getter(t, obj), want)
			if !errors.Is(err, errRelease) || got != (releaseSnapshot{}) {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestReadHelmFieldsRejectsBadPayload(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"name differs", `"name":"node-policy"`, `"name":"other-policy"`},
		{"namespace differs", `"namespace":"fence-system"`, `"namespace":"elsewhere"`},
		{"revision differs", `"version":3`, `"version":4`},
		{"null version", `"version":3`, `"version":null`},
		{"duplicate revision", `"version":3`, `"version":4,"version":3`},
		{"case-alias status", `"status":"uninstalling"`, `"status":"uninstalling","Status":"deployed"`},
		{"duplicate status", `"status":"uninstalling"`, `"status":"deployed","status":"uninstalling"`},
		{"hook absent", "node-policy-retire-node-a", "unrelated-other"},
		{"duplicate hook name", `"name":"unrelated"`, `"name":"node-policy-retire-node-a"`},
		{"different manifest", "exact enrolled Helm hook manifest", "different manifest"},
		{"wrong hook kind", `"kind":"Job"`, `"kind":"Pod"`},
		{"time malformed", "2023-11-15T03:58:20+05:45", "private-token-would-be-redacted"},
		{"second JSON root", "\n ]\n}", "\n ]\n}{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, _, _ := exactIntent()
			payload := strings.Replace(helmPayload, tc.from, tc.to, 1)
			if payload == helmPayload {
				t.Fatal("test mutation did not change the input")
			}
			got, err := readHelmFields(t.Context(), getter(t, helmSecret(t, want, payload)), want)
			if !errors.Is(err, errRelease) || got != (releaseSnapshot{}) || strings.Contains(err.Error(), "private-token") {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestReleaseJSONLimits(t *testing.T) {
	twoMembers := append(gzipBytes(t, "{}"), gzipBytes(t, "{}")...)
	for name, blob := range map[string][]byte{
		"two gzip members":    []byte(base64.StdEncoding.EncodeToString(twoMembers)),
		"trailing data":       []byte(base64.StdEncoding.EncodeToString(append(gzipBytes(t, "{}"), 0))),
		"gzip truncated":      []byte(base64.StdEncoding.EncodeToString(gzipBytes(t, "{}")[:12])),
		"bad base64":          []byte("not base64!"),
		"legacy raw":          []byte(base64.StdEncoding.EncodeToString([]byte("{}"))),
		"base64 with newline": append([]byte(base64.StdEncoding.EncodeToString(gzipBytes(t, "{}"))), '\n'),
		"too large input":     bytes.Repeat([]byte{'A'}, maxReleaseBlob+1),
		"too large expansion": []byte(base64.StdEncoding.EncodeToString(gzipBytes(t, strings.Repeat(" ", maxReleaseJSON+1)))),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := releaseJSON(blob); ok {
				t.Fatal("accepted invalid envelope")
			}
		})
	}
}

func TestReadHelmFieldsFailsClosedOnAPIErrorAndCancellation(t *testing.T) {
	want, _, _ := exactIntent()
	priv := errors.New("sensitive-body-must-not-appear")
	source := getHelmSecret(func(context.Context, string, metav1.GetOptions) (*corev1.Secret, error) { return nil, priv })
	_, err := readHelmFields(t.Context(), source, want)
	if !errors.Is(err, errRelease) || strings.Contains(err.Error(), priv.Error()) {
		t.Fatalf("wrong public error: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source = getHelmSecret(func(context.Context, string, metav1.GetOptions) (*corev1.Secret, error) {
		t.Fatal("canceled call touched API")
		return nil, nil
	})
	_, err = readHelmFields(ctx, source, want)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("wrong canceled error: %v", err)
	}
}
