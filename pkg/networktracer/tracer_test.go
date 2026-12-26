// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package networktracer

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

func newFakeTracer(netnsByPid map[int]uint64) (*Tracer[struct{}], *atomic.Int64, *atomic.Int64) {
	var createCount atomic.Int64
	var activeCount atomic.Int64

	var t *Tracer[struct{}]
	t = &Tracer[struct{}]{
		attachments: make(map[uint64]*attachment),
		getNetNsFn: func(pid int) (uint64, error) {
			ns, ok := netnsByPid[pid]
			if !ok {
				return 0, fmt.Errorf("netns not found for pid %d", pid)
			}
			return ns, nil
		},
		newAttachmentFn: func(key string, pid uint32, netns uint64) (*attachment, error) {
			createCount.Add(1)
			activeCount.Add(1)
			return &attachment{
				sockFd: -1,
				users:  map[string]struct{}{key: {}},
			}, nil
		},
		releaseAttachmentFn: func(netns uint64, a *attachment) {
			activeCount.Add(-1)
			delete(t.attachments, netns)
		},
	}
	return t, &createCount, &activeCount
}

func makeContainer(id string, pid uint32) *containercollection.Container {
	return &containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				ContainerID:  id,
				ContainerPID: pid,
			},
		},
	}
}

func TestDetachContainerBeforeAttachContainerRefused(t *testing.T) {
	tr, created, active := newFakeTracer(map[int]uint64{101: 1000})
	c := makeContainer("container-early-detach", 101)

	if err := tr.DetachContainer(c); err == nil {
		t.Fatal("expected error when detaching unattached container")
	}

	if err := tr.AttachContainer(c); !errors.Is(err, ErrContainerDetached) {
		t.Fatalf("first AttachContainer err = %v, want ErrContainerDetached", err)
	}
	if err := tr.AttachContainer(c); !errors.Is(err, ErrContainerDetached) {
		t.Fatalf("duplicate AttachContainer err = %v, want ErrContainerDetached", err)
	}

	if got := created.Load(); got != 0 {
		t.Fatalf("newAttachment called %d times, want 0", got)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("active attachments = %d, want 0", got)
	}
	if got := len(tr.attachments); got != 0 {
		t.Fatalf("len(attachments) = %d, want 0", got)
	}
}

func TestDetachPidBeforeAttachPidRefusedThenPidReuseAllowed(t *testing.T) {
	const pid = uint32(202)
	tr, created, active := newFakeTracer(map[int]uint64{int(pid): 2000})

	if err := tr.Detach(pid); err == nil {
		t.Fatal("expected error when detaching unattached pid")
	}

	if err := tr.Attach(pid); !errors.Is(err, ErrContainerDetached) {
		t.Fatalf("first Attach(pid) err = %v, want ErrContainerDetached", err)
	}
	if got := created.Load(); got != 0 {
		t.Fatalf("newAttachment called %d times after tombstoned Attach, want 0", got)
	}

	if err := tr.Attach(pid); err != nil {
		t.Fatalf("reused Attach(pid) unexpected error: %v", err)
	}
	if got := created.Load(); got != 1 {
		t.Fatalf("newAttachment called %d times after PID reuse, want 1", got)
	}
	if got := active.Load(); got != 1 {
		t.Fatalf("active attachments = %d, want 1", got)
	}

	if err := tr.Detach(pid); err != nil {
		t.Fatalf("reused Detach(pid) unexpected error: %v", err)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("active attachments after Detach = %d, want 0", got)
	}
	if got := len(tr.attachments); got != 0 {
		t.Fatalf("len(attachments) after Detach = %d, want 0", got)
	}
}

func TestSharedNetnsSidecarDetachBeforeAttachDoesNotPinAttachment(t *testing.T) {
	tr, created, active := newFakeTracer(map[int]uint64{301: 3000, 302: 3000})
	cA := makeContainer("container-a", 301)
	cB := makeContainer("container-b", 302)

	if err := tr.AttachContainer(cA); err != nil {
		t.Fatalf("AttachContainer(A) failed: %v", err)
	}
	if err := tr.DetachContainer(cB); err == nil {
		t.Fatal("expected error when detaching unattached container B")
	}
	if err := tr.AttachContainer(cB); !errors.Is(err, ErrContainerDetached) {
		t.Fatalf("AttachContainer(B) err = %v, want ErrContainerDetached", err)
	}
	if got := created.Load(); got != 1 {
		t.Fatalf("newAttachment called %d times, want 1", got)
	}
	if err := tr.DetachContainer(cA); err != nil {
		t.Fatalf("DetachContainer(A) failed: %v", err)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("active attachments = %d, want 0", got)
	}
	if got := len(tr.attachments); got != 0 {
		t.Fatalf("len(attachments) = %d, want 0", got)
	}
}

func TestConcurrentAttachAndDetachContainerNeverLeaks(t *testing.T) {
	const pairs = 200
	netnsByPid := make(map[int]uint64, pairs)
	for i := 0; i < pairs; i++ {
		netnsByPid[1000+i] = uint64(5000 + i)
	}
	tr, _, active := newFakeTracer(netnsByPid)

	var wg sync.WaitGroup
	for i := 0; i < pairs; i++ {
		c := makeContainer(fmt.Sprintf("cid-%d", i), uint32(1000+i))
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			err := tr.AttachContainer(c)
			if err != nil && !errors.Is(err, ErrContainerDetached) {
				t.Errorf("AttachContainer(%s) unexpected error: %v", c.Runtime.ContainerID, err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = tr.DetachContainer(c)
		}()
		close(start)
	}
	wg.Wait()

	if got := active.Load(); got != 0 {
		t.Fatalf("active attachments after concurrent attach/detach = %d, want 0", got)
	}
	if got := len(tr.attachments); got != 0 {
		t.Fatalf("len(attachments) after concurrent attach/detach = %d, want 0", got)
	}
}

func TestDetachedTombstoneRingBounded(t *testing.T) {
	const overflow = 512
	total := maxDetachedTombstones + overflow
	netnsByPid := make(map[int]uint64, total)
	for i := 0; i < total; i++ {
		netnsByPid[10000+i] = uint64(100000 + i)
	}
	tr, created, active := newFakeTracer(netnsByPid)

	for i := 0; i < total; i++ {
		c := makeContainer(fmt.Sprintf("ring-cid-%d", i), uint32(10000+i))
		_ = tr.DetachContainer(c)
	}

	if got := len(tr.detached); got != maxDetachedTombstones {
		t.Fatalf("len(detached) = %d, want %d", got, maxDetachedTombstones)
	}

	for i := overflow; i < total; i++ {
		c := makeContainer(fmt.Sprintf("ring-cid-%d", i), uint32(10000+i))
		if err := tr.AttachContainer(c); !errors.Is(err, ErrContainerDetached) {
			t.Fatalf("retained container %d AttachContainer err = %v, want ErrContainerDetached", i, err)
		}
	}

	for i := 0; i < overflow; i++ {
		c := makeContainer(fmt.Sprintf("ring-cid-%d", i), uint32(10000+i))
		if err := tr.AttachContainer(c); err != nil {
			t.Fatalf("evicted container %d AttachContainer err = %v, want nil", i, err)
		}
		if err := tr.DetachContainer(c); err != nil {
			t.Fatalf("evicted container %d DetachContainer err = %v, want nil", i, err)
		}
	}
	if got := created.Load(); got != overflow {
		t.Fatalf("created = %d, want %d", got, overflow)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
}
