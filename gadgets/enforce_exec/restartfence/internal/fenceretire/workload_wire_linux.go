//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"io"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const maxWorkloadObjectBytes = 2 << 20

// readWorkloadJSON preserves fields unknown to this client version. The caller
// must validate these snapshots; reads alone establish no admission or custody.
// The reviewed client transport must also bound non-success response bodies,
// which client-go consumes internally before Stream returns an error.
func readWorkloadJSON(ctx context.Context, kube kubernetes.Interface, namespace, jobName, podName string) (job, pod []byte, err error) {
	if ctx == nil || kube == nil || len(validation.IsDNS1123Label(namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(jobName)) != 0 || len(validation.IsDNS1123Subdomain(podName)) != 0 {
		return nil, nil, errWorkload
	}
	ctx, cancel := context.WithTimeout(ctx, intentReadTimeout)
	defer cancel()
	read := func(client rest.Interface, resource, name string) ([]byte, error) {
		if client == nil || ctx.Err() != nil {
			return nil, errWorkload
		}
		// No resourceVersion means the default most-recent GET, not an
		// explicitly allowed stale cache read. Do not follow Retry-After.
		body, err := client.Get().Namespace(namespace).Resource(resource).Name(name).
			SetHeader("Accept", "application/json").Timeout(intentReadTimeout).MaxRetries(0).Stream(ctx)
		if err != nil {
			return nil, errWorkload
		}
		defer body.Close()
		data, err := io.ReadAll(io.LimitReader(body, maxWorkloadObjectBytes+1))
		if err != nil || ctx.Err() != nil || len(data) == 0 || len(data) > maxWorkloadObjectBytes {
			return nil, errWorkload
		}
		return data, nil
	}
	job, err = read(kube.BatchV1().RESTClient(), "jobs", jobName)
	if err != nil {
		return nil, nil, errWorkload
	}
	pod, err = read(kube.CoreV1().RESTClient(), "pods", podName)
	if err != nil {
		return nil, nil, errWorkload
	}
	return job, pod, nil
}
