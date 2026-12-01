//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// The generated client and the fixed credential transport both participate;
// only the final HTTP exchange is synthetic. No cluster or credentials are used.
func TestEnrolledWorkloadChain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mutation  string
		missing   string
		successor bool
		want      error
		calls     int
	}{
		{name: "exact admitted workload", calls: 10},
		{name: "successor uses exact new Secret only", calls: 10, successor: true},
		{name: "successor refuses old Secret UID", mutation: "stale UID", want: errRelease, calls: 2, successor: true},
		{name: "privileged actual Pod", mutation: "privileged", want: errWorkload, calls: 8},
		{name: "unknown actual Pod field", mutation: "unknown", want: errWorkload, calls: 8},
		{name: "unknown actual Job field", mutation: "job unknown", want: errWorkload, calls: 8},
		{name: "release changes after workload read", mutation: "release", want: errRelease, calls: 9},
		{name: "independent anchor changes after API observations", mutation: "anchor", want: errEnrollment, calls: 10},
		{name: "missing Job fingerprint", missing: "job", want: errWorkload},
		{name: "missing Pod fingerprint", missing: "pod", want: errWorkload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, expected, job, pod, node := exactObjects()
			originalUID, originalRevision := want.releaseUID, want.revision
			payload := helmPayload
			if tc.successor {
				want.releaseUID, want.revision = "authorized-successor-uid", originalRevision+1
				expected.releaseUID, expected.revision = want.releaseUID, want.revision
				payload = strings.Replace(helmPayload, `"version":3`, `"version":4`, 1)
			}
			want.bootID = "903609d8-c786-407b-bcdf-6c00cb064325"
			expected.localBootID = want.bootID
			expected.hookStarted = expected.hookStarted.UTC()
			identity, review := exactInvocation()
			_, _, now := exactIntent()
			rawJob, rawPod, _ := admittedRaw(t, string(job.UID), string(pod.UID))
			align := func(raw []byte, created time.Time) []byte {
				raw = bytes.ReplaceAll(raw, []byte("retirement-on-node-a"), []byte(want.hook))
				raw = bytes.ReplaceAll(raw, []byte(`"current-pod"`), []byte(`"`+pod.Name+`"`))
				raw = bytes.ReplaceAll(raw, []byte(`"serviceAccountName":"retirement"`), []byte(`"serviceAccountName":"`+identity.serviceAccount+`"`))
				return bytes.Replace(raw, []byte(`"metadata":{`), []byte(`"metadata":{"creationTimestamp":"`+created.UTC().Format(time.RFC3339)+`",`), 1)
			}
			rawJob, rawPod = align(rawJob, expected.jobCreated), align(rawPod, expected.podCreated)
			admitted, err := admittedWorkloadDigests(rawJob, rawPod, expected, pod.Name)
			if err != nil {
				t.Fatal(err)
			}
			// Serve the typed and raw views from the same API object. Unknown fields
			// disappear in the typed projection but must still affect the raw proof.
			switch tc.mutation {
			case "privileged":
				rawPod = bytes.Replace(rawPod, []byte(`"containers":[{`), []byte(`"containers":[{"securityContext":{"privileged":true},`), 1)
			case "unknown":
				rawPod = bytes.Replace(rawPod, []byte("9007199254740992"), []byte("9007199254740993"), 1)
			case "job unknown":
				rawJob = bytes.Replace(rawJob, []byte("9007199254740992"), []byte("9007199254740993"), 1)
			}
			if err := json.Unmarshal(rawJob, job); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(rawPod, pod); err != nil {
				t.Fatal(err)
			}
			if tc.missing == "job" {
				admitted.job = [32]byte{}
			}
			if tc.missing == "pod" {
				admitted.pod = [32]byte{}
			}
			node.APIVersion, node.Kind = "v1", "Node"
			node.Labels = map[string]string{"fence.example/enrolled": "yes"}
			node.Status.NodeInfo.BootID = want.bootID
			fleet := fleetEnrollment{selector: "fence.example/enrolled=yes", targets: []fleetTarget{
				{node: want.node, nodeUID: want.nodeUID, bootID: want.bootID, hook: want.hook, manifestDigest: want.manifestDigest},
			}}
			store := helmSecret(t, want, payload)
			if tc.mutation == "stale UID" {
				store.UID = types.UID(originalUID)
			}
			store.APIVersion, store.Kind = "v1", "Secret"
			finalStore := store.DeepCopy()
			if tc.mutation == "release" {
				finalStore.ResourceVersion = "43"
			}
			review.APIVersion, review.Kind = "authentication.k8s.io/v1", "SelfSubjectReview"
			marshal := func(v any) []byte {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			secretPath := "/api/v1/namespaces/" + want.namespace + "/secrets/" + store.Name
			jobPath := "/apis/batch/v1/namespaces/" + want.namespace + "/jobs/" + want.hook
			podPath := "/api/v1/namespaces/" + want.namespace + "/pods/" + pod.Name
			reviewPath := "/apis/authentication.k8s.io/v1/selfsubjectreviews"
			steps := []struct {
				method, path string
				body         []byte
			}{
				{"POST", reviewPath, marshal(review)},
				{"GET", secretPath, marshal(store)},
				{"GET", jobPath, marshal(job)},
				{"GET", podPath, marshal(pod)},
				{"GET", "/api/v1/nodes/" + want.node, marshal(node)},
				{"GET", "/api/v1/nodes", marshal(&corev1.NodeList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"}, ListMeta: metav1.ListMeta{ResourceVersion: "43"}, Items: []corev1.Node{*node}})},
				{"GET", jobPath, rawJob},
				{"GET", podPath, rawPod},
				{"GET", secretPath, marshal(finalStore)},
				{"POST", reviewPath, marshal(review)},
			}
			calls := 0
			transport := &retirementBearerTransport{token: "fixture.token.only", base: identityWire(func(r *http.Request) (*http.Response, error) {
				if calls >= tc.calls {
					t.Fatalf("unexpected request after stop boundary: %s %s", r.Method, r.URL.Path)
				}
				deadline, bounded := r.Context().Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > intentReadTimeout {
					t.Fatal("request lacks bounded context")
				}
				step := steps[calls]
				calls++
				if r.Method != step.method || r.URL.Path != step.path || r.URL.Scheme != "https" || r.URL.Host != retirementAPIHost || r.Header.Get("Authorization") != "Bearer fixture.token.only" {
					t.Fatalf("request %d: got %s %s; want %s %s", calls, r.Method, r.URL, step.method, step.path)
				}
				if calls != 6 && r.URL.Query().Get("timeout") != intentReadTimeout.String() {
					t.Fatalf("request %d lacks bounded API timeout", calls)
				}
				if calls == 6 && r.URL.Query().Get("labelSelector") != fleet.selector {
					t.Fatal("wrong fleet selector")
				}
				if (calls == 7 || calls == 8) && r.Header.Get("Accept") != "application/json" {
					t.Fatal("raw workload request must preserve unknown JSON fields")
				}
				status := http.StatusOK
				if step.method == "POST" {
					status = http.StatusCreated
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(step.body))), Request: r}, nil
			})}
			client, err := kubernetes.NewForConfigAndClient(&rest.Config{Host: retirementAPIURL, Timeout: intentReadTimeout}, &http.Client{Transport: transport, Timeout: intentReadTimeout})
			if err != nil {
				t.Fatal(err)
			}
			if tc.missing != "" {
				got, err := observeBoundFleet(t.Context(), client, want, identity, want.bootID, func() time.Time { return now }, fleet, admitted)
				if !errors.Is(err, tc.want) || calls != tc.calls || got != (readback{}) {
					t.Fatalf("missing fingerprint yielded %+v, %v, calls %d", got, err, calls)
				}
				return
			}

			rec := exactEnrollmentRecord()
			rec.Namespace, rec.Release, rec.ReleaseUID, rec.Revision = want.namespace, want.release, originalUID, originalRevision
			rec.ServiceAccount, rec.ServiceAccountUID, rec.Selector = identity.serviceAccount, identity.serviceAccountUID, fleet.selector
			target := &rec.Targets[0]
			target.Node, target.UID, target.Boot, target.Hook = want.node, want.nodeUID, want.bootID, want.hook
			target.Manifest = hex.EncodeToString(want.manifestDigest[:])
			target.AdmittedJob, target.AdmittedPod = hex.EncodeToString(admitted.job[:]), hex.EncodeToString(admitted.pod[:])
			rec.Targets = rec.Targets[:1]
			doc := marshalEnrollment(t, rec)
			anchor := marshalEnrollment(t, anchorFor(want.node, doc))
			origin, err := bindDesignatedScope(anchor, doc)
			if err != nil {
				t.Fatal(err)
			}
			selector := selectorRecord{
				Format: 1, Phase: selectorOriginActive, NamespaceUID: "fixture-namespace-uid",
				AuthoritySHA256: selectorDigest(origin.authoritySHA256), EnrollmentSHA256: selectorDigest(origin.enrollmentSHA256),
				Namespace: rec.Namespace, Release: rec.Release, OriginReleaseUID: originalUID, OriginRevision: originalRevision,
				Node: target.Node, NodeUID: target.UID, BootID: target.Boot,
				Birth: target.Graph.Birth, ObjectSHA256: target.Graph.ObjectSHA256, ManifestSHA256: target.Graph.ManifestSHA256,
			}
			selectorRaw := marshalEnrollment(t, selector)
			if tc.successor {
				for _, phase := range []string{selectorPaused, selectorStaged, selectorSuccessorActive} {
					prev := selectorRaw
					selector.Phase, selector.PreviousSHA256 = phase, selectorDigest(sha256.Sum256(prev))
					switch phase {
					case selectorPaused:
						selector.OperationSHA256, selector.ClosureSHA256 = enrollmentHex("operation"), enrollmentHex("closure")
					case selectorStaged:
						selector.PlanSHA256, selector.FleetSHA256 = enrollmentHex("plan"), enrollmentHex("fleet pause")
						selector.SuccessorUID, selector.SuccessorRevision = want.releaseUID, want.revision
					case selectorSuccessorActive:
						selector.ActivationSHA256 = enrollmentHex("fleet staged activation")
					}
					selectorRaw = marshalEnrollment(t, selector)
					if _, err := ValidateSelectorTransition(anchor, doc, prev, selectorRaw, sha256.Sum256(selectorRaw)); err != nil {
						t.Fatal(err)
					}
				}
			}
			anchorReads := 0
			selected, err := observeRetirementWithSelector(t.Context(), func() ([]byte, error) {
				anchorReads++
				if anchorReads == 2 && tc.mutation == "anchor" {
					return []byte("{}"), nil
				}
				return anchor, nil
			}, func() ([]byte, error) {
				return selectorRaw, nil
			}, func(string, int64) ([]byte, error) {
				return doc, nil
			}, func(ctx context.Context, local enrollment, _ apiEnrollment, fleet fleetEnrollment, shapes admittedDigests) (readback, error) {
				return observeBoundFleet(ctx, client, local, identity, want.bootID, func() time.Time { return now }, fleet, shapes)
			})
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("got error %v and %d requests; want %v and %d", err, calls, tc.want, tc.calls)
			}
			got := selected.observation
			if tc.want == nil && (got.intent != expected || got.graph.bootID != want.bootID ||
				hex.EncodeToString(got.graph.birth[:]) != target.Graph.Birth ||
				hex.EncodeToString(got.graph.objectSHA256[:]) != target.Graph.ObjectSHA256 ||
				hex.EncodeToString(got.graph.manifestSHA256[:]) != target.Graph.ManifestSHA256 || anchorReads != 2) {
				t.Fatalf("wrong graph-bound observation: %+v, want intent %+v and graph %+v", got, expected, target.Graph)
			}
			if tc.want != nil && got != (designatedObservation{}) {
				t.Fatal("failure released a partial observation or graph identity")
			}
			if tc.want == nil && (selected.recheck == nil || selected.recheck(t.Context()) != nil) {
				t.Fatal("successful selected observation could not recheck the same custody")
			}
		})
	}
}
