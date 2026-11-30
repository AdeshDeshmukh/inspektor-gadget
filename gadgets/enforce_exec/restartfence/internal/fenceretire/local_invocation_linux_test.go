//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestReadInvocationFiles(t *testing.T) {
	const boot = "ba0c13d4-50a8-4b9a-8df1-643b5ac2e149"
	for _, tc := range []struct {
		name        string
		replacement map[string]string
		missing     string
		want        error
		reads       int
	}{
		{"exact", nil, "", nil, 3},
		{"name contains newline", map[string]string{projectedPodName: "own-pod\n"}, "", errOwnPod, 2},
		{"uid blank", map[string]string{projectedPodUID: ""}, "", errOwnPod, 2},
		{"boot contains spare newline", map[string]string{localBootPath: boot + "\n\n"}, "", errNode, 3},
		{"boot contains upper case", map[string]string{localBootPath: strings.ToUpper(boot)}, "", errNode, 3},
		{"all-zero boot", map[string]string{localBootPath: "00000000-0000-0000-0000-000000000000"}, "", errNode, 3},
		{"wrong boot groups", map[string]string{localBootPath: strings.Replace(boot, "-", "a", 1)}, "", errNode, 3},
		{"name missing", nil, projectedPodName, errOwnPod, 1},
		{"uid missing", nil, projectedPodUID, errOwnPod, 2},
		{"boot missing", nil, localBootPath, errNode, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]string{projectedPodName: "own-pod", projectedPodUID: "pod-uid", localBootPath: boot + "\n"}
			paths := []string{projectedPodName, projectedPodUID, localBootPath}
			limits := []int64{253, 128, 64}
			for k, v := range tc.replacement {
				data[k] = v
			}
			delete(data, tc.missing)
			var gotPaths []string
			source := func(path string, limit int64) ([]byte, error) {
				i := len(gotPaths)
				if i >= len(limits) || limit != limits[i] {
					t.Fatalf("wrong file limit for %s: %d", path, limit)
				}
				gotPaths = append(gotPaths, path)
				item, ok := data[path]
				if !ok {
					return nil, errors.New("untrusted path failure")
				}
				return []byte(item), nil
			}
			account := apiEnrollment{serviceAccount: "fence-retire", serviceAccountUID: "enrolled-sa"}
			id, local, err := readInvocationFiles(source, "fence-system", account)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(gotPaths, paths[:tc.reads]) {
				t.Fatalf("got error %v, paths %v; want %v %v", err, gotPaths, tc.want, paths[:tc.reads])
			}
			if tc.want == nil && (local != boot || id.podName != "own-pod" || id.podUID != "pod-uid" ||
				id.serviceAccountUID != account.serviceAccountUID) {
				t.Fatalf("wrong files/enrollment join: %+v, boot %q", id, local)
			}
			if tc.want != nil && (id != (invocationIdentity{}) || local != "") {
				t.Fatal("failed file read returned a partial identity")
			}
		})
	}
}
