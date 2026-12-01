//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func workloadWireClient(t *testing.T, fn identityWire) kubernetes.Interface {
	t.Helper()
	client, err := kubernetes.NewForConfigAndClient(&rest.Config{Host: retirementAPIURL}, &http.Client{Transport: fn})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func workloadResponse(r *http.Request, body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: body, Request: r}
}

func TestReadWorkloadJSONWire(t *testing.T) {
	jobJSON := `{"apiVersion":"batch/v1","kind":"Job","spec":{"futureUnknown":{"important":true}}}`
	podJSON := `{"apiVersion":"v1","kind":"Pod","spec":{"futureField":[1,2,3]}}`
	calls := 0
	client := workloadWireClient(t, func(r *http.Request) (*http.Response, error) {
		calls++
		path, body := "/apis/batch/v1/namespaces/enrolled/jobs/hook.job", jobJSON
		if calls == 2 {
			path, body = "/api/v1/namespaces/enrolled/pods/hook.pod", podJSON
		}
		deadline, ok := r.Context().Deadline()
		if calls > 2 || r.Method != http.MethodGet || r.URL.Path != path || r.URL.Host != retirementAPIHost || r.Header.Get("Accept") != "application/json" ||
			r.URL.RawQuery != "timeout=10s" || !ok || time.Until(deadline) > intentReadTimeout || time.Until(deadline) <= 0 {
			t.Fatalf("unexpected request %s %s, Accept=%q, deadline=%v", r.Method, r.URL, r.Header.Get("Accept"), deadline)
		}
		return workloadResponse(r, io.NopCloser(strings.NewReader(body))), nil
	})
	job, pod, err := readWorkloadJSON(t.Context(), client, "enrolled", "hook.job", "hook.pod")
	if err != nil || calls != 2 || string(job) != jobJSON || string(pod) != podJSON {
		t.Fatalf("raw snapshots not preserved: calls=%d error=%v", calls, err)
	}
}

type workloadBrokenBody struct{}

func (workloadBrokenBody) Read([]byte) (int, error) { return 0, errors.New("secret server detail") }
func (workloadBrokenBody) Close() error             { return nil }

func TestReadWorkloadJSONRefuses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		namespace string
		job       string
		pod       string
	}{
		{"empty namespace", "", "job", "pod"}, {"path namespace", "../other", "job", "pod"},
		{"empty job", "ns", "", "pod"}, {"job subresource", "ns", "job/status", "pod"},
		{"encoded pod", "ns", "job", "pod%2flog"}, {"empty pod", "ns", "job", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := workloadWireClient(t, func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid names dispatched request")
				return nil, nil
			})
			job, pod, err := readWorkloadJSON(t.Context(), client, tc.namespace, tc.job, tc.pod)
			if job != nil || pod != nil || err != errWorkload { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
				t.Fatal("invalid names not refused")
			}
		})
	}
	for _, mode := range []string{"empty", "oversize", "read error", "http error", "cancel", "transport error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			client := workloadWireClient(t, func(r *http.Request) (*http.Response, error) {
				calls++
				body := io.NopCloser(strings.NewReader(`{"spec":{}}`))
				if calls == 2 {
					switch mode {
					case "empty":
						body = io.NopCloser(strings.NewReader(""))
					case "oversize":
						body = io.NopCloser(strings.NewReader(strings.Repeat("x", maxWorkloadObjectBytes+1)))
					case "read error":
						body = workloadBrokenBody{}
					case "cancel":
						cancel()
					case "transport error":
						return nil, errors.New("secret credential detail")
					case "http error":
						resp := workloadResponse(r, io.NopCloser(strings.NewReader("secret server detail")))
						resp.StatusCode = http.StatusForbidden
						return resp, nil
					}
				}
				return workloadResponse(r, body), nil
			})
			job, pod, err := readWorkloadJSON(ctx, client, "ns", "job", "pod")
			if calls != 2 || job != nil || pod != nil || err != errWorkload { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
				t.Fatalf("failure leaked partial bytes/error: calls=%d error=%v", calls, err)
			}
		})
	}
}

type workloadCountingBody struct {
	read   int
	closed bool
}

func (b *workloadCountingBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	b.read += len(p)
	return len(p), nil
}
func (b *workloadCountingBody) Close() error { b.closed = true; return nil }

func TestReadWorkloadJSONBoundedConsumption(t *testing.T) {
	body := &workloadCountingBody{}
	calls := 0
	client := workloadWireClient(t, func(r *http.Request) (*http.Response, error) {
		calls++
		return workloadResponse(r, body), nil
	})
	job, pod, err := readWorkloadJSON(t.Context(), client, "ns", "job", "pod")
	if err != errWorkload || job != nil || pod != nil || calls != 1 || body.read != maxWorkloadObjectBytes+1 || !body.closed { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
		t.Fatalf("unbounded or unclosed stream: read=%d closed=%v calls=%d err=%v", body.read, body.closed, calls, err)
	}
}

func TestReadWorkloadJSONCanceledBeforeDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := workloadWireClient(t, func(*http.Request) (*http.Response, error) { t.Fatal("canceled request dispatched"); return nil, nil })
	job, pod, err := readWorkloadJSON(ctx, client, "ns", "job", "pod")
	if job != nil || pod != nil || err != errWorkload { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
		t.Fatal("canceled read not refused")
	}
}

func TestReadWorkloadJSONDoesNotRetry(t *testing.T) {
	calls := 0
	client := workloadWireClient(t, func(r *http.Request) (*http.Response, error) {
		calls++
		resp := workloadResponse(r, io.NopCloser(strings.NewReader("redacted")))
		resp.StatusCode = http.StatusTooManyRequests
		resp.Header.Set("Retry-After", "1")
		return resp, nil
	})
	job, pod, err := readWorkloadJSON(t.Context(), client, "ns", "job", "pod")
	if err != errWorkload || job != nil || pod != nil || calls != 1 { //nolint:errorlint // exactly the sentinel: no wrapped detail may leak
		t.Fatalf("unexpected retry: calls=%d err=%v", calls, err)
	}
}
