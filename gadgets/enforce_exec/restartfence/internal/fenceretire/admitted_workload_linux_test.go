//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func admittedRaw(t *testing.T, jobUID, podUID string) ([]byte, []byte, readback) {
	t.Helper()
	name, ns := "retirement-on-node-a", "fence-system"
	labels := map[string]any{
		controllerUIDLabel: jobUID, "controller-uid": jobUID,
		"batch.kubernetes.io/job-name": name, "job-name": name,
	}
	podSpec := map[string]any{
		"nodeName": "node-a", "serviceAccountName": "retirement",
		"containers": []any{map[string]any{
			"name": "fence-retirement", "image": "ghcr.io/example/retirement@sha256:test",
			"futureAPIField": json.Number("9007199254740992"),
			"volumeMounts":   []any{map[string]any{"name": "authority", "readOnly": true}},
		}},
	}
	job := map[string]any{
		"apiVersion": "batch/v1", "kind": "Job",
		"metadata": map[string]any{"namespace": ns, "name": name, "uid": jobUID, "resourceVersion": "11",
			"labels": labels, "annotations": map[string]any{"helm.sh/hook": "pre-delete"}},
		"spec": map[string]any{
			"selector":       map[string]any{"matchLabels": map[string]any{controllerUIDLabel: jobUID}},
			"manualSelector": false,
			"template":       map[string]any{"metadata": map[string]any{"labels": labels}, "spec": podSpec},
		},
	}
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": ns, "name": "current-pod", "uid": podUID, "resourceVersion": "13",
			"labels": labels, "ownerReferences": []any{map[string]any{
				"apiVersion": "batch/v1", "kind": "Job", "name": name, "uid": jobUID, "controller": true, "blockOwnerDeletion": true,
			}},
		},
		"spec": podSpec,
	}
	return marshalEnrollment(t, job), marshalEnrollment(t, pod), readback{
		namespace: ns, jobName: name, jobUID: jobUID, podUID: podUID, node: "node-a",
	}
}

func TestAdmittedWorkloadDigestsStableVerifiedGeneration(t *testing.T) {
	aJob, aPod, a := admittedRaw(t, "job-uid-a", "pod-uid-a")
	bJob, bPod, b := admittedRaw(t, "job-uid-b", "pod-uid-b")
	gotA, errA := admittedWorkloadDigests(aJob, aPod, a, "current-pod")
	gotB, errB := admittedWorkloadDigests(bJob, bPod, b, "current-pod")
	if errA != nil || errB != nil || gotA != gotB || gotA.job == ([32]byte{}) || gotA.job == gotA.pod {
		t.Fatalf("unexpected digest result: %+v %+v %v %v", gotA, gotB, errA, errB)
	}
	if _, err := admittedWorkloadDigests(bJob, aPod, a, "current-pod"); !errors.Is(err, errWorkload) {
		t.Fatalf("different live Job instance accepted: %v", err)
	}
}

func TestAdmittedWorkloadDigestsPreserveExecutionShape(t *testing.T) {
	job, pod, want := admittedRaw(t, "job-uid-a", "pod-uid-a")
	orig, err := admittedWorkloadDigests(job, pod, want, "current-pod")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"unknown nested future number", "9007199254740992", "9007199254740993"},
		{"read only authority mount", `"readOnly":true`, `"readOnly":false`},
		{"projected credentials identity", `"serviceAccountName":"retirement"`, `"serviceAccountName":"other"`},
		{"unexpected field", `"spec":{"containers"`, `"spec":{"shareProcessNamespace":true,"containers"`},
		{"network selection annotation", `"metadata":{"labels"`, `"metadata":{"annotations":{"example.com/network":"other"},"labels"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := bytes.Replace(pod, []byte(tc.from), []byte(tc.to), 1)
			if bytes.Equal(pod, changed) {
				t.Fatal("test mutation was inert")
			}
			got, err := admittedWorkloadDigests(job, changed, want, "current-pod")
			if err != nil || got.job != orig.job || got.pod == orig.pod {
				t.Fatalf("admitted Pod execution drift not retained: %+v, %v", got, err)
			}
		})
	}
}

func TestAdmittedWorkloadDigestsRejectWrongAssociation(t *testing.T) {
	job, pod, want := admittedRaw(t, "job-uid-a", "pod-uid-a")
	for _, tc := range []struct {
		name, from, to string
		job            bool
	}{
		{"manual selector", `"manualSelector":false`, `"manualSelector":true`, true},
		{"foreign selector", `"matchLabels":{"batch.kubernetes.io/controller-uid":"job-uid-a"}`,
			`"matchLabels":{"batch.kubernetes.io/controller-uid":"job-uid-a","example.com/x":"y"}`, true},
		{"duplicate nested spec", `"futureAPIField":9007199254740992`, `"futureAPIField":3,"futureAPIField":9007199254740992`, false},
		{"missing controlled deletion owner", `"blockOwnerDeletion":true,`, "", false},
		{"stale controller UID label", `"controller-uid":"job-uid-a"`, `"controller-uid":"old-job"`, false},
		{"wrong effective node", `"nodeName":"node-a"`, `"nodeName":"other"`, false},
		{"deleting", `"metadata":{"labels"`, `"metadata":{"deletionTimestamp":"2026-01-01T00:00:00Z","labels"`, false},
		{"wrong kind", `"kind":"Pod"`, `"kind":"Secret"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, p := job, pod
			if tc.job {
				j = bytes.Replace(job, []byte(tc.from), []byte(tc.to), 1)
			} else {
				p = bytes.Replace(pod, []byte(tc.from), []byte(tc.to), 1)
			}
			if bytes.Equal(j, job) && bytes.Equal(p, pod) {
				t.Fatal("test mutation was inert")
			}
			got, err := admittedWorkloadDigests(j, p, want, "current-pod")
			if !errors.Is(err, errWorkload) || got != (admittedDigests{}) {
				t.Fatalf("association failure produced %+v, %v", got, err)
			}
		})
	}
}

type errorBodyCloser struct {
	io.Reader
	closed bool
}

func (b *errorBodyCloser) Close() error { b.closed = true; return nil }

func TestRetirementNonSuccessResponseBound(t *testing.T) {
	for _, tc := range []struct {
		name   string
		known  int64
		length int
		fail   bool
	}{
		{"exact cap", -1, maxRetirementError, false},
		{"unknown length oversize", -1, maxRetirementError + 1, true},
		{"known oversize", maxRetirementError + 1, maxRetirementError + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &errorBodyCloser{Reader: strings.NewReader(strings.Repeat("x", tc.length))}
			transport := &retirementBearerTransport{token: "test.token.only", base: identityWire(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusForbidden, ContentLength: tc.known, Body: body, Request: r}, nil
			})}
			req, err := http.NewRequestWithContext(t.Context(), "GET", retirementAPIURL+"/api/v1/nodes/node-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := transport.RoundTrip(req)
			if err == nil {
				_, err = io.ReadAll(res.Body)
				if closeErr := res.Body.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			if !body.closed || tc.fail && !errors.Is(err, errAPITransport) || !tc.fail && err != nil {
				t.Fatalf("incorrect body bound/fd handling: %v closed=%t", err, body.closed)
			}
		})
	}
}

func TestVerifyAdmittedWorkloadViaFixedWire(t *testing.T) {
	job, pod, observed := admittedRaw(t, "job-uid-a", "pod-uid-a")
	enrolled, err := admittedWorkloadDigests(job, pod, observed, "current-pod")
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{false, true} {
		p := pod
		if changed {
			p = bytes.Replace(pod, []byte("9007199254740992"), []byte("9007199254740993"), 1)
		}
		requests := 0
		wire := &retirementBearerTransport{token: "test.token.only", base: identityWire(func(r *http.Request) (*http.Response, error) {
			var response []byte
			requests++
			switch r.URL.Path {
			case "/apis/batch/v1/namespaces/fence-system/jobs/retirement-on-node-a":
				response = job
			case "/api/v1/namespaces/fence-system/pods/current-pod":
				response = p
			default:
				t.Fatalf("unexpected request: %v", r.URL)
			}
			return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(response)),
				Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(response)),
				Request: r}, nil
		})}
		api, err := kubernetes.NewForConfigAndClient(&rest.Config{Host: retirementAPIURL, Timeout: intentReadTimeout},
			&http.Client{Transport: wire, Timeout: intentReadTimeout})
		if err != nil {
			t.Fatal(err)
		}
		err = verifyAdmittedWorkload(t.Context(), api, observed, "current-pod", enrolled)
		if requests != 2 || changed && !errors.Is(err, errWorkload) || !changed && err != nil {
			t.Fatalf("changed=%t, requests=%d, err=%v", changed, requests, err)
		}
	}
}
