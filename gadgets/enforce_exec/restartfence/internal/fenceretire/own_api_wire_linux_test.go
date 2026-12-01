//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type identityWire func(*http.Request) (*http.Response, error)

func (fn identityWire) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestTypedSelfReviewThroughFixedGuard(t *testing.T) {
	want, result := exactInvocation()
	result.APIVersion, result.Kind = "authentication.k8s.io/v1", "SelfSubjectReview"
	out, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	transport := &retirementBearerTransport{
		token: "fixture.token.only",
		base: identityWire(func(r *http.Request) (*http.Response, error) {
			requests++
			if r.Method != "POST" || r.URL.Scheme != "https" || r.URL.Host != retirementAPIHost ||
				r.URL.Path != "/apis/authentication.k8s.io/v1/selfsubjectreviews" ||
				r.URL.Query().Get("timeout") != intentReadTimeout.String() ||
				r.Header.Get("Authorization") != "Bearer fixture.token.only" {
				t.Fatalf("unexpected generated request shape: %q %q", r.Method, r.URL.RequestURI())
			}
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(string(out))),
				Request:    r,
			}, nil
		}),
	}
	client, err := kubernetes.NewForConfigAndClient(&rest.Config{
		Host: retirementAPIURL, UserAgent: "test-fence-retirement", Timeout: intentReadTimeout,
	}, &http.Client{Transport: transport, Timeout: intentReadTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if err := requireOwnPod(t.Context(), client.AuthenticationV1().SelfSubjectReviews(), want); err != nil || requests != 1 {
		t.Fatalf("typed selfreview got %v, dispatched requests %d", err, requests)
	}
}
