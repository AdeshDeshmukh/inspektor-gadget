//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type retirementRoundTrip func(*http.Request) (*http.Response, error)

func (f retirementRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func transportTestCA(t *testing.T) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "offline retirement test only"},
		NotBefore:    time.Unix(1_600_000_000, 0),
		NotAfter:     time.Unix(2_000_000_000, 0),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func transportFixture(t *testing.T) (*http.Client, *retirementBearerTransport) {
	t.Helper()
	ca := transportTestCA(t)
	client, err := newRetirementHTTPClient(ca, []byte("test.header.signature"), sha256.Sum256(ca))
	if err != nil {
		t.Fatal(err)
	}
	return client, client.Transport.(*retirementBearerTransport)
}

func TestRetirementTransportConfiguration(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://untrusted.invalid")
	t.Setenv("HTTP_PROXY", "http://untrusted.invalid")
	t.Setenv("KUBERNETES_SERVICE_HOST", "untrusted.invalid")
	t.Setenv("KUBECONFIG", "/untrusted")
	client, bearer := transportFixture(t)
	base := bearer.base.(*http.Transport)
	if base.Proxy != nil || base.TLSClientConfig.InsecureSkipVerify ||
		base.TLSClientConfig.RootCAs == nil || base.TLSClientConfig.ServerName != retirementAPIHost ||
		base.TLSClientConfig.MinVersion != tls.VersionTLS12 || len(base.TLSClientConfig.Certificates) != 0 ||
		base.DialContext == nil || base.TLSHandshakeTimeout <= 0 || base.ResponseHeaderTimeout <= 0 ||
		client.Timeout != intentReadTimeout || base.MaxResponseHeaderBytes <= 0 || !base.DisableCompression {
		t.Fatal("unsafe or unbounded transport configuration")
	}
	if err := client.CheckRedirect(nil, nil); !errors.Is(err, errAPITransport) {
		t.Fatal("redirect not rejected")
	}
	// The configured CertPool must not borrow mutable PEM input.
	ca := transportTestCA(t)
	original := bytes.Clone(ca)
	client, err := newRetirementHTTPClient(ca, []byte("test.header.signature"), sha256.Sum256(ca))
	if err != nil {
		t.Fatal(err)
	}
	for i := range ca {
		ca[i] = 0
	}
	block, _ := pem.Decode(original)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := client.Transport.(*retirementBearerTransport).base.(*http.Transport).TLSClientConfig.RootCAs
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: time.Unix(1_800_000_000, 0)}); err != nil {
		t.Fatalf("CA pool did not retain its verified snapshot: %v", err)
	}
}

func TestRetirementTransportRejectsBadMaterial(t *testing.T) {
	ca := transportTestCA(t)
	for _, tc := range []struct {
		name      string
		ca, token []byte
		digest    [32]byte
	}{
		{"no enrolled digest", ca, []byte("a.b.c"), [32]byte{}},
		{"wrong digest", ca, []byte("a.b.c"), sha256.Sum256([]byte("other"))},
		{"no CA", nil, []byte("a.b.c"), sha256.Sum256(nil)},
		{"malformed CA", []byte("not PEM"), []byte("a.b.c"), sha256.Sum256([]byte("not PEM"))},
		{"trailing junk", append(bytes.Clone(ca), []byte("junk")...), []byte("a.b.c"), sha256.Sum256(append(bytes.Clone(ca), []byte("junk")...))},
		{"empty token", ca, nil, sha256.Sum256(ca)},
		{"token newline", ca, []byte("a.b.c\n"), sha256.Sum256(ca)},
		{"token header injection", ca, []byte("a.b.c\r\nAuthorization: other"), sha256.Sum256(ca)},
		{"token segment absent", ca, []byte("a..c"), sha256.Sum256(ca)},
		{"token no JWT shape", ca, []byte("token"), sha256.Sum256(ca)},
		{"token too large", ca, bytes.Repeat([]byte{'a'}, maxRetirementToken+1), sha256.Sum256(ca)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := newRetirementHTTPClient(tc.ca, tc.token, tc.digest)
			if client != nil || !errors.Is(err, errAPITransport) || err.Error() != errAPITransport.Error() {
				t.Fatalf("material accepted or leaked: %v", err)
			}
		})
	}
}

func TestRetirementTransportRejectsAlternateAuthorityAndWrites(t *testing.T) {
	for _, tc := range []struct{ name, method, url, host, header string }{
		{"http", "GET", "http://kubernetes.default.svc/api/v1/nodes", "", ""},
		{"other host", "GET", "https://other.invalid/api/v1/nodes", "", ""},
		{"alternate port", "GET", "https://kubernetes.default.svc:443/api/v1/nodes", "", ""},
		{"userinfo", "GET", "https://user@kubernetes.default.svc/api/v1/nodes", "", ""},
		{"host header", "GET", retirementAPIURL + "/api/v1/nodes", "other.invalid", ""},
		{"authorization", "GET", retirementAPIURL + "/api/v1/nodes", "", "authorization"},
		{"proxy authorization", "GET", retirementAPIURL + "/api/v1/nodes", "", "proxy-authorization"},
		{"impersonation", "GET", retirementAPIURL + "/api/v1/nodes", "", "Impersonate-User"},
		{"job create", "POST", retirementAPIURL + "/apis/batch/v1/namespaces/ns/jobs", "", ""},
		{"token request", "POST", retirementAPIURL + "/api/v1/namespaces/ns/serviceaccounts/a/token", "", ""},
		{"pod delete", "DELETE", retirementAPIURL + "/api/v1/namespaces/ns/pods/a", "", ""},
		{"pod exec GET", "GET", retirementAPIURL + "/api/v1/namespaces/ns/pods/a/exec", "", ""},
		{"node proxy GET", "GET", retirementAPIURL + "/api/v1/nodes/a/proxy", "", ""},
		{"pod proxy GET", "GET", retirementAPIURL + "/api/v1/namespaces/ns/pods/a/proxy", "", ""},
		{"unrelated resource", "GET", retirementAPIURL + "/api/v1/namespaces/ns/configmaps/a", "", ""},
		{"Secret collection", "GET", retirementAPIURL + "/api/v1/namespaces/ns/secrets", "", ""},
		{"encoded alias", "GET", retirementAPIURL + "/api/v1/nodes/%61", "", ""},
		{"traversal", "GET", retirementAPIURL + "/api/v1/nodes/..", "", ""},
		{"SSR query", "POST", retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews?x=y", "", ""},
		{"SSR extended timeout", "POST", retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews?timeout=11s", "", ""},
		{"SSR duplicate timeout", "POST", retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews?timeout=1s&timeout=1s", "", ""},
		{"SSR zero timeout", "POST", retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews?timeout=0s", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, tr := transportFixture(t)
			tr.base = retirementRoundTrip(func(*http.Request) (*http.Response, error) {
				t.Fatal("refused request reached underlying transport")
				return nil, nil
			})
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			if tc.header != "" {
				req.Header[tc.header] = []string{"untrusted"}
			}
			_, err = client.Do(req)
			if !errors.Is(err, errAPITransport) {
				t.Fatalf("request accepted: %v", err)
			}
		})
	}
}

func TestRetirementTransportSnapshotAndTypedRequests(t *testing.T) {
	ca := transportTestCA(t)
	token := []byte("test.header.signature")
	client, err := newRetirementHTTPClient(ca, token, sha256.Sum256(ca))
	if err != nil {
		t.Fatal(err)
	}
	for i := range token {
		token[i] = 'X'
	}
	tr := client.Transport.(*retirementBearerTransport)
	var seen []string
	tr.base = retirementRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer test.header.signature" {
			t.Fatal("did not use immutable token snapshot")
		}
		if _, ok := req.Context().Deadline(); !ok {
			t.Fatal("HTTP request has no deadline")
		}
		seen = append(seen, req.Method+" "+req.URL.String())
		body := `{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-a"}}`
		if req.Method == "POST" {
			body = `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{}}`
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	kube, err := kubernetes.NewForConfigAndClient(&rest.Config{Host: retirementAPIURL}, client)
	if err != nil {
		t.Fatal(err)
	}
	node, err := kube.CoreV1().Nodes().Get(t.Context(), "node-a", metav1.GetOptions{})
	if err != nil || node.Name != "node-a" {
		t.Fatalf("typed request: %v", err)
	}
	if _, err := kube.AuthenticationV1().SelfSubjectReviews().Create(t.Context(), &authv1.SelfSubjectReview{}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("typed self review: %v", err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), "POST", retirementAPIURL+"/apis/authentication.k8s.io/v1/selfsubjectreviews", strings.NewReader("{}"))
	result, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	result.Body.Close()
	if req.Header.Get("Authorization") != "" {
		t.Fatal("mutated caller request")
	}
	want := []string{
		"GET " + retirementAPIURL + "/api/v1/nodes/node-a?timeout=10s",
		"POST " + retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews?timeout=10s",
		"POST " + retirementAPIURL + "/apis/authentication.k8s.io/v1/selfsubjectreviews",
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("requests %v", seen)
	}
}

func TestRetirementReadPaths(t *testing.T) {
	for _, path := range []string{
		"/api/v1/nodes", "/api/v1/nodes/node-a",
		"/api/v1/namespaces/fence-system/pods/own-pod",
		"/api/v1/namespaces/fence-system/secrets/sh.helm.release.v1.owner.v3",
		"/apis/batch/v1/namespaces/fence-system/jobs/owner-retire-node",
	} {
		if !retirementReadPath(path) {
			t.Errorf("valid read path refused: %s", path)
		}
	}
}

func TestRetirementTransportDoesNotFollowRedirect(t *testing.T) {
	client, tr := transportFixture(t)
	count := 0
	tr.base = retirementRoundTrip(func(req *http.Request) (*http.Response, error) {
		count++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://other.invalid/steal"}},
			Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	req, _ := http.NewRequestWithContext(t.Context(), "GET", retirementAPIURL+"/api/v1/nodes", nil)
	resp, err := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, errAPITransport) || count != 1 {
		t.Fatalf("redirect err=%v count=%d", err, count)
	}
}

func TestReadRetirementProjection(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "..data")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(real, "token")
	if err := os.WriteFile(path, []byte("a.b.c"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "token")
	if err := os.Symlink(filepath.Join("..data", "token"), link); err != nil {
		t.Fatal(err)
	}
	got, err := readRetirementProjection(link, 16)
	if err != nil || string(got) != "a.b.c" {
		t.Fatalf("projection %q %v", got, err)
	}
	for _, tc := range []struct {
		name, path string
		limit      int64
	}{
		{"directory", real, 16}, {"too large", link, 2}, {"missing", filepath.Join(base, "missing"), 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readRetirementProjection(tc.path, tc.limit)
			if got != nil || !errors.Is(err, errAPITransport) {
				t.Fatalf("invalid projection accepted: %v", err)
			}
		})
	}
	fifo := filepath.Join(base, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = readRetirementProjection(fifo, 16)
	if got != nil || !errors.Is(err, errAPITransport) {
		t.Fatal("FIFO accepted")
	}
}

func TestRetirementTransportCancellation(t *testing.T) {
	client, tr := transportFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tr.base = retirementRoundTrip(func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })
	req, _ := http.NewRequestWithContext(ctx, "GET", retirementAPIURL+"/api/v1/nodes", nil)
	if _, err := client.Do(req); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
}
