//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type listFleetNodes func(context.Context, metav1.ListOptions) (*corev1.NodeList, error)

func (list listFleetNodes) List(ctx context.Context, options metav1.ListOptions) (*corev1.NodeList, error) {
	return list(ctx, options)
}

func exactFleetNodeSnapshot() (fleetEnrollment, *corev1.NodeList) {
	fleet := fleetEnrollment{
		selector: "fence.example/enrolled=yes",
		targets: []fleetTarget{
			{node: "node-a", nodeUID: "node-uid-a", bootID: "boot-a", hook: "retire-node-a", manifestDigest: sha256.Sum256([]byte("hook-a"))},
			{node: "node-b", nodeUID: "node-uid-b", bootID: "boot-b", hook: "retire-node-b", manifestDigest: sha256.Sum256([]byte("hook-b"))},
		},
	}
	list := &corev1.NodeList{ListMeta: metav1.ListMeta{ResourceVersion: "100"}}
	for _, target := range fleet.targets {
		list.Items = append(list.Items, corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: target.node, UID: types.UID(target.nodeUID), Labels: map[string]string{"fence.example/enrolled": "yes"}},
			Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{BootID: target.bootID}},
		})
	}
	return fleet, list
}

func TestReadFleetNodesExactSnapshot(t *testing.T) {
	fleet, snapshot := exactFleetNodeSnapshot()
	original := snapshot.DeepCopy()
	calls := 0
	source := listFleetNodes(func(ctx context.Context, options metav1.ListOptions) (*corev1.NodeList, error) {
		calls++
		expected := metav1.ListOptions{LabelSelector: fleet.selector, Limit: int64(maxFleetTargets + 1)}
		if !reflect.DeepEqual(options, expected) {
			t.Fatalf("options %+v, want %+v", options, expected)
		}
		deadline, exists := ctx.Deadline()
		if !exists || time.Until(deadline) <= 0 || time.Until(deadline) > intentReadTimeout {
			t.Fatal("missing or extended bounded reader deadline")
		}
		return snapshot, nil
	})
	if err := readFleetNodes(t.Context(), source, fleet); err != nil || calls != 1 {
		t.Fatalf("read: err=%v calls=%d", err, calls)
	}
	if !reflect.DeepEqual(snapshot, original) {
		t.Fatal("reader mutated supplied snapshot")
	}
	// No Pod inventory exists in this fixture: both nodes remain required.
	snapshot.Items = snapshot.Items[:1]
	if err := readFleetNodes(t.Context(), source, fleet); !errors.Is(err, errFleet) {
		t.Fatalf("missing agent-independent target was accepted: %v", err)
	}
}

func TestReadFleetNodesRejectsIncompleteOrMismatchedSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*corev1.NodeList) *corev1.NodeList
	}{
		{"nil result", func(*corev1.NodeList) *corev1.NodeList { return nil }},
		{"no snapshot version", func(l *corev1.NodeList) *corev1.NodeList { l.ResourceVersion = ""; return l }},
		{"continuation", func(l *corev1.NodeList) *corev1.NodeList { l.Continue = "next"; return l }},
		{"remaining objects", func(l *corev1.NodeList) *corev1.NodeList { n := int64(1); l.RemainingItemCount = &n; return l }},
		{"negative remaining", func(l *corev1.NodeList) *corev1.NodeList { n := int64(-1); l.RemainingItemCount = &n; return l }},
		{"empty snapshot", func(l *corev1.NodeList) *corev1.NodeList { l.Items = nil; return l }},
		{"missing target", func(l *corev1.NodeList) *corev1.NodeList { l.Items = l.Items[:1]; return l }},
		{"extra target", func(l *corev1.NodeList) *corev1.NodeList { l.Items = append(l.Items, *l.Items[0].DeepCopy()); return l }},
		{"duplicate target", func(l *corev1.NodeList) *corev1.NodeList { l.Items[1] = *l.Items[0].DeepCopy(); return l }},
		{"renamed target", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].Name = "other-node"; return l }},
		{"same name replaced UID", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].UID = "replacement"; return l }},
		{"missing UID", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].UID = ""; return l }},
		{"boot changed", func(l *corev1.NodeList) *corev1.NodeList {
			l.Items[0].Status.NodeInfo.BootID = "another-boot"
			return l
		}},
		{"boot unknown", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].Status.NodeInfo.BootID = ""; return l }},
		{"namespaced node", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].Namespace = "invalid"; return l }},
		{"node deleting", func(l *corev1.NodeList) *corev1.NodeList {
			now := metav1.Now()
			l.Items[0].DeletionTimestamp = &now
			return l
		}},
		{"server ignored selector", func(l *corev1.NodeList) *corev1.NodeList { l.Items[0].Labels = nil; return l }},
		{"label disagrees", func(l *corev1.NodeList) *corev1.NodeList {
			l.Items[0].Labels["fence.example/enrolled"] = "no"
			return l
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fleet, list := exactFleetNodeSnapshot()
			list = tc.change(list)
			calls := 0
			source := listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) {
				calls++
				return list, nil
			})
			if err := readFleetNodes(t.Context(), source, fleet); !errors.Is(err, errFleet) || calls != 1 {
				t.Fatalf("err=%v calls=%d", err, calls)
			}
		})
	}
}

func TestReadFleetNodesZeroRemainingAndOrderIndependent(t *testing.T) {
	fleet, list := exactFleetNodeSnapshot()
	zero := int64(0)
	list.RemainingItemCount = &zero
	list.Items[0], list.Items[1] = list.Items[1], list.Items[0]
	source := listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) { return list, nil })
	if err := readFleetNodes(t.Context(), source, fleet); err != nil {
		t.Fatal(err)
	}
}

func TestReadFleetNodesRejectsInvalidEnrollmentBeforeAPI(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fleetEnrollment)
	}{
		{"empty selector", func(f *fleetEnrollment) { f.selector = "" }},
		{"invalid selector", func(f *fleetEnrollment) { f.selector = "broken in (" }},
		{"empty enrollment", func(f *fleetEnrollment) { f.targets = nil }},
		{"duplicate enrollment", func(f *fleetEnrollment) { f.targets[1] = f.targets[0] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fleet, _ := exactFleetNodeSnapshot()
			tc.change(&fleet)
			source := listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) {
				t.Fatal("invalid enrollment touched API")
				return nil, nil
			})
			if err := readFleetNodes(t.Context(), source, fleet); !errors.Is(err, errFleet) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestReadFleetNodesFailuresAndCancellation(t *testing.T) {
	fleet, list := exactFleetNodeSnapshot()
	if err := readFleetNodes(t.Context(), nil, fleet); !errors.Is(err, errFleet) {
		t.Fatalf("nil source: %v", err)
	}
	sensitive := errors.New("sensitive API body")
	source := listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) { return nil, sensitive })
	if err := readFleetNodes(t.Context(), source, fleet); !errors.Is(err, errFleet) || strings.Contains(err.Error(), sensitive.Error()) {
		t.Fatalf("API failure: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source = listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) {
		t.Fatal("canceled caller touched API")
		return nil, nil
	})
	if err := readFleetNodes(ctx, source, fleet); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-list canceled: %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	source = listFleetNodes(func(context.Context, metav1.ListOptions) (*corev1.NodeList, error) {
		cancel()
		return list, nil
	})
	if err := readFleetNodes(ctx, source, fleet); !errors.Is(err, context.Canceled) {
		t.Fatalf("post-list canceled: %v", err)
	}
}
