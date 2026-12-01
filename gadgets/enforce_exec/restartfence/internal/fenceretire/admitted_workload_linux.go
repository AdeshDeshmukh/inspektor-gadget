//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"

	"k8s.io/client-go/kubernetes"
)

var errWorkload = errors.New("fence retirement requires the exact enrolled admitted workload")

const (
	controllerUIDLabel = "batch.kubernetes.io/controller-uid"
	normalizedJobUID   = "f3-generated-job-uid"
)

// An admitted shape is the complete raw, versioned API Spec plus all its
// top-level labels and annotations. Only checked Job-generated UID fields
// are normalized. Preserve unknown nested fields instead of decoding to Go's
// current typed API and silently dropping them. These observations are not
// an admission control or authorizer.
type workloadProjection struct {
	Format      int            `json:"format"`
	APIVersion  string         `json:"apiVersion"`
	Kind        string         `json:"kind"`
	Spec        map[string]any `json:"spec"`
	Labels      map[string]any `json:"labels"`
	Annotations map[string]any `json:"annotations"`
}

type admittedDigests struct {
	job, pod [32]byte
}

func workloadObject(raw []byte) (meta, spec map[string]any, version, kind string, ok bool) {
	if len(raw) == 0 || len(raw) > maxWorkloadObjectBytes || !jsontext.Value(raw).IsValid() {
		return nil, nil, "", "", false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber() // Keep integer values above float64 precision distinct.
	var object map[string]any
	if d.Decode(&object) != nil {
		return nil, nil, "", "", false
	}
	meta, spec = objectAt(object, "metadata"), objectAt(object, "spec")
	version, _ = object["apiVersion"].(string)
	kind, _ = object["kind"].(string)
	if meta == nil || len(spec) == 0 || meta["deletionTimestamp"] != nil {
		return nil, nil, "", "", false
	}
	return meta, spec, version, kind, true
}

func objectAt(object map[string]any, key string) map[string]any {
	value, _ := object[key].(map[string]any)
	return value
}

// None, null and an empty map are equivalent for string metadata maps only;
// do not normalize this way for arbitrary execution Spec fields.
func objectMetadataFields(meta map[string]any, key string) (map[string]any, bool) {
	if meta[key] == nil {
		return nil, true
	}
	value := objectAt(meta, key)
	if value == nil {
		return nil, false
	}
	for _, entry := range value {
		if _, ok := entry.(string); !ok {
			return nil, false
		}
	}
	if len(value) == 0 {
		return nil, true
	}
	return value, true
}

func normalizeJobLabels(labels map[string]any, name, uid string) bool {
	for _, key := range []string{controllerUIDLabel, "controller-uid"} {
		if labels[key] != uid {
			return false
		}
	}
	for _, key := range []string{"batch.kubernetes.io/job-name", "job-name"} {
		if labels[key] != name {
			return false
		}
	}
	labels[controllerUIDLabel], labels["controller-uid"] = normalizedJobUID, normalizedJobUID
	return true
}

func normalizeOptionalJobLabels(labels map[string]any, name, uid string) bool {
	// Depending on API defaulting, generated template labels may also be
	// present on the Job itself. Refuse a partial or substituted cohort.
	for _, k := range []string{controllerUIDLabel, "controller-uid", "batch.kubernetes.io/job-name", "job-name"} {
		if _, exists := labels[k]; exists {
			return normalizeJobLabels(labels, name, uid)
		}
	}
	return true
}

func normalizedJobSpec(jobSpec map[string]any, name, uid string) bool {
	if value, exists := jobSpec["manualSelector"]; exists && value != false {
		return false
	}
	selector := objectAt(jobSpec, "selector")
	match := objectAt(selector, "matchLabels")
	// Only the server's automatic controller selector. Unrecognized selector
	// forms are refused rather than removed from the digest.
	if len(selector) != 1 || len(match) != 1 || match[controllerUIDLabel] != uid {
		return false
	}
	labels, ok := objectMetadataFields(objectAt(objectAt(jobSpec, "template"), "metadata"), "labels")
	if !ok || !normalizeJobLabels(labels, name, uid) {
		return false
	}
	match[controllerUIDLabel] = normalizedJobUID
	return true
}

func workloadIdentity(meta map[string]any, namespace, name, uid string) bool {
	rv, _ := meta["resourceVersion"].(string)
	return namespace != "" && name != "" && uid != "" && rv != "" &&
		meta["namespace"] == namespace && meta["name"] == name && meta["uid"] == uid
}

func controlledByJob(podMeta map[string]any, name, uid string) bool {
	owners, ok := podMeta["ownerReferences"].([]any)
	if !ok || len(owners) != 1 {
		return false
	}
	owner, ok := owners[0].(map[string]any)
	return ok && len(owner) == 6 && owner["apiVersion"] == "batch/v1" && owner["kind"] == "Job" &&
		owner["controller"] == true && owner["blockOwnerDeletion"] == true &&
		owner["name"] == name && owner["uid"] == uid
}

func admittedWorkloadDigests(jobRaw, podRaw []byte, expected readback, podName string) (admittedDigests, error) {
	jm, js, jver, jkind, jok := workloadObject(jobRaw)
	pm, ps, pver, pkind, pok := workloadObject(podRaw)
	if !jok || !pok || jver != "batch/v1" || jkind != "Job" || pver != "v1" || pkind != "Pod" ||
		!workloadIdentity(jm, expected.namespace, expected.jobName, expected.jobUID) ||
		!workloadIdentity(pm, expected.namespace, podName, expected.podUID) ||
		!controlledByJob(pm, expected.jobName, expected.jobUID) ||
		expected.node == "" || ps["nodeName"] != expected.node ||
		!normalizedJobSpec(js, expected.jobName, expected.jobUID) {
		return admittedDigests{}, errWorkload
	}
	jlabels, jlOK := objectMetadataFields(jm, "labels")
	jannotations, jaOK := objectMetadataFields(jm, "annotations")
	plabels, plOK := objectMetadataFields(pm, "labels")
	pannotations, paOK := objectMetadataFields(pm, "annotations")
	if !jlOK || !jaOK || !plOK || !paOK ||
		!normalizeOptionalJobLabels(jlabels, expected.jobName, expected.jobUID) ||
		!normalizeJobLabels(plabels, expected.jobName, expected.jobUID) {
		return admittedDigests{}, errWorkload
	}
	job, je := json.Marshal(workloadProjection{1, jver, jkind, js, jlabels, jannotations})
	pod, pe := json.Marshal(workloadProjection{1, pver, pkind, ps, plabels, pannotations})
	if je != nil || pe != nil {
		return admittedDigests{}, errWorkload
	}
	return admittedDigests{job: sha256.Sum256(job), pod: sha256.Sum256(pod)}, nil
}

// Only an independently enrolled shape can be compared here. Trusted launch,
// enrollment provenance and continuous graph custody must be enforced by the
// caller; neither matching digest is sufficient authority to retire.
func verifyAdmittedWorkload(ctx context.Context, api kubernetes.Interface, observed readback, podName string, enrolled admittedDigests) error {
	if enrolled.job == ([32]byte{}) || enrolled.pod == ([32]byte{}) {
		return errWorkload
	}
	job, pod, err := readWorkloadJSON(ctx, api, observed.namespace, observed.jobName, podName)
	if err != nil {
		return err
	}
	got, err := admittedWorkloadDigests(job, pod, observed, podName)
	if err != nil || got != enrolled {
		return errWorkload
	}
	return ctx.Err()
}
