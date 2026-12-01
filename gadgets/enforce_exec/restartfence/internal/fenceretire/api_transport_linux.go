//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	retirementAPIHost   = "kubernetes.default.svc"
	retirementAPIURL    = "https://" + retirementAPIHost
	retirementCAPath    = "/var/run/kubescape-fence-retirement/ca.crt"
	retirementTokenPath = "/var/run/kubescape-fence-retirement/token"
	maxRetirementCA     = 1 << 20
	maxRetirementToken  = 16 << 10
	maxRetirementError  = 64 << 10
)

var errAPITransport = errors.New("fence retirement API transport refused")

// openRetirementAPI uses only this operation's fixed projected credentials.
// Projection symlinks are intentional; a path alone does not establish custody.
// The caller must attest the actual Job/Pod projection and independently enroll
// the CA digest. No environment, kubeconfig, executable credential plugin,
// implicit system root store, or mutable token-file refresh is used.
func openRetirementAPI(caDigest [32]byte) (kubernetes.Interface, error) {
	if caDigest == ([32]byte{}) {
		return nil, errAPITransport
	}
	ca, err := readRetirementProjection(retirementCAPath, maxRetirementCA)
	if err != nil {
		return nil, errAPITransport
	}
	token, err := readRetirementProjection(retirementTokenPath, maxRetirementToken)
	if err != nil {
		return nil, errAPITransport
	}
	client, err := newRetirementHTTPClient(ca, token, caDigest)
	if err != nil {
		return nil, errAPITransport
	}
	kube, err := kubernetes.NewForConfigAndClient(&rest.Config{
		Host:      retirementAPIURL,
		UserAgent: "kubescape-fence-retirement",
		Timeout:   intentReadTimeout,
	}, client)
	if err != nil {
		return nil, errAPITransport
	}
	return kube, nil
}

// Read the opened regular-file snapshot, not a second lookup of its symlink.
// O_NONBLOCK prevents a substituted FIFO from hanging before its type check.
func readRetirementProjection(path string, limit int64) ([]byte, error) {
	if limit <= 0 || limit > maxRetirementCA {
		return nil, errAPITransport
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errAPITransport
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errAPITransport
	}
	value, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(value) == 0 || int64(len(value)) > limit {
		return nil, errAPITransport
	}
	return value, nil
}

func newRetirementHTTPClient(caPEM, bearer []byte, caDigest [32]byte) (*http.Client, error) {
	if len(caPEM) == 0 || len(caPEM) > maxRetirementCA || caDigest == ([32]byte{}) ||
		sha256.Sum256(caPEM) != caDigest || len(bearer) == 0 || len(bearer) > maxRetirementToken {
		return nil, errAPITransport
	}
	// Projected bound tokens are compact JWTs. This only establishes safe
	// HTTP syntax; the API server, not this client, authenticates the token.
	for _, c := range bearer {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return nil, errAPITransport
		}
	}
	if bytes.Count(bearer, []byte{'.'}) != 2 {
		return nil, errAPITransport
	}
	for part := range bytes.SplitSeq(bearer, []byte{'.'}) {
		if len(part) == 0 {
			return nil, errAPITransport
		}
	}
	roots := x509.NewCertPool()
	remaining := bytes.TrimSpace(caPEM)
	count := 0
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errAPITransport
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errAPITransport
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, errAPITransport
		}
		roots.AddCert(cert)
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errAPITransport
	}
	base := &http.Transport{
		Proxy:       nil, // Never consult HTTP(S)_PROXY or environment bypasses.
		DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: retirementAPIHost,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		DisableCompression:     true,
	}
	return &http.Client{
		Transport: &retirementBearerTransport{base: base, token: string(bearer)},
		Timeout:   intentReadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errAPITransport
		},
	}, nil
}

type retirementBearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t *retirementBearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != retirementAPIHost ||
		req.URL.User != nil || req.URL.Opaque != "" || req.URL.Fragment != "" ||
		req.URL.RawPath != "" ||
		req.Host != "" && req.Host != retirementAPIHost {
		return nil, errAPITransport
	}
	// The sole non-read API call is the server-computed, nonpersistent
	// identity review. No workload/RBAC/token mutation can use this client.
	if req.Method == http.MethodGet && !retirementReadPath(req.URL.Path) {
		return nil, errAPITransport
	}
	if req.Method != http.MethodGet && (req.Method != http.MethodPost ||
		req.URL.Path != "/apis/authentication.k8s.io/v1/selfsubjectreviews" ||
		!retirementReviewQuery(req.URL)) {
		return nil, errAPITransport
	}
	for name := range req.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "proxy-authorization" || strings.HasPrefix(lower, "impersonate-") {
			return nil, errAPITransport
		}
	}
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+t.token)
	res, err := t.base.RoundTrip(copy)
	if err != nil || res == nil || res.Body == nil || res.StatusCode >= 200 && res.StatusCode < 300 {
		return res, err
	}
	// client-go reads a Stream's non-2xx response before the caller can
	// limit it. Reject oversize bodies here, including responses of unknown
	// length, before returning an error to the scoped API callers.
	if res.ContentLength > maxRetirementError {
		res.Body.Close()
		return nil, errAPITransport
	}
	res.Body = &retirementErrorBody{ReadCloser: res.Body, remaining: maxRetirementError}
	return res, nil
}

type retirementErrorBody struct {
	io.ReadCloser
	remaining int64
}

func (b *retirementErrorBody) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, errAPITransport
	}
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return 0, errAPITransport
	}
	return n, err
}

func retirementReviewQuery(address *url.URL) bool {
	if address.ForceQuery {
		return false
	}
	if address.RawQuery == "" {
		return true
	}
	query, err := url.ParseQuery(address.RawQuery)
	if err != nil || len(query) != 1 || len(query["timeout"]) != 1 {
		return false
	}
	limit, err := time.ParseDuration(query["timeout"][0])
	return err == nil && limit > 0 && limit <= intentReadTimeout
}

// A GET is not inherently read-only: exec and proxy endpoints also accept it.
// Permit only the typed parent resources this observer actually reads.
func retirementReadPath(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	validName := func(name string) bool { return len(validation.IsDNS1123Subdomain(name)) == 0 }
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == "v1" {
		if parts[2] == "nodes" {
			return len(parts) == 3 || len(parts) == 4 && validName(parts[3])
		}
		return len(parts) == 6 && parts[2] == "namespaces" &&
			len(validation.IsDNS1123Label(parts[3])) == 0 &&
			(parts[4] == "pods" || parts[4] == "secrets") && validName(parts[5])
	}
	return len(parts) == 7 && parts[0] == "apis" && parts[1] == "batch" && parts[2] == "v1" &&
		parts[3] == "namespaces" && len(validation.IsDNS1123Label(parts[4])) == 0 &&
		parts[5] == "jobs" && validName(parts[6])
}
