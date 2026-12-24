// Copyright 2019-2024 The Inspektor Gadget authors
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

//go:build !withoutebpf

package gadgets

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// CloseLink closes l if it's not nil and returns nil
func CloseLink(l link.Link) link.Link {
	if l != nil {
		l.Close()
	}
	return nil
}

const (
	bootOffsetRefreshInterval = 500 * time.Millisecond
	bootOffsetDeadband        = time.Millisecond
	bootOffsetMaxSlew         = 250 * time.Millisecond
	bootOffsetSampleAttempts  = 3
)

type bootTimeMapping struct {
	offsetNs int64
	anchorTs int64
	anchorW  int64
}

func (m *bootTimeMapping) eval(ts int64) int64 {
	if m.anchorTs == 0 {
		return ts + m.offsetNs
	}
	if ts <= m.anchorTs {
		return m.anchorW - (m.anchorTs - ts)
	}
	ramp := m.anchorW + (ts-m.anchorTs)/2
	target := ts + m.offsetNs
	if target > ramp {
		return target
	}
	return ramp
}

type bootTimeConverter struct {
	wallNow func() int64
	bootNow func() (int64, error)
	mapping atomic.Pointer[bootTimeMapping]
}

func systemBootNow() (int64, error) {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		return 0, err
	}
	return t.Sec*1e9 + t.Nsec, nil
}

func systemWallNow() int64 {
	return time.Now().UnixNano()
}

func (c *bootTimeConverter) sample(requireTight bool) (bootMid int64, offsetNs int64, ok bool, err error) {
	for i := 0; i < bootOffsetSampleAttempts; i++ {
		b1, e1 := c.bootNow()
		if e1 != nil {
			return 0, 0, false, e1
		}
		w := c.wallNow()
		b2, e2 := c.bootNow()
		if e2 != nil {
			return 0, 0, false, e2
		}
		spread := b2 - b1
		bootMid = b1 + spread/2
		offsetNs = w - bootMid
		if spread >= 0 && spread <= int64(bootOffsetDeadband) {
			return bootMid, offsetNs, true, nil
		}
	}
	if requireTight {
		return 0, 0, false, nil
	}
	return bootMid, offsetNs, true, nil
}

func newBootTimeConverter(wallNow func() int64, bootNow func() (int64, error)) (*bootTimeConverter, error) {
	c := &bootTimeConverter{
		wallNow: wallNow,
		bootNow: bootNow,
	}
	_, offsetNs, _, err := c.sample(false)
	if err != nil {
		return nil, err
	}
	c.mapping.Store(&bootTimeMapping{offsetNs: offsetNs})
	return c, nil
}

func (c *bootTimeConverter) refresh() {
	bootMid, measured, ok, err := c.sample(true)
	if err != nil || !ok {
		return
	}
	cur := c.mapping.Load()
	delta := measured - cur.offsetNs
	if delta > -int64(bootOffsetDeadband) && delta < int64(bootOffsetDeadband) {
		if cur.anchorTs != 0 {
			convDist := 2 * (cur.anchorW - (cur.anchorTs + cur.offsetNs))
			if bootMid >= cur.anchorTs+convDist {
				c.mapping.Store(&bootTimeMapping{offsetNs: cur.offsetNs})
			}
		}
		return
	}
	if delta >= int64(bootOffsetDeadband) || delta < -int64(bootOffsetMaxSlew) {
		c.mapping.Store(&bootTimeMapping{offsetNs: measured})
		return
	}
	c.mapping.Store(&bootTimeMapping{
		offsetNs: measured,
		anchorTs: bootMid,
		anchorW:  cur.eval(bootMid),
	})
}

func (c *bootTimeConverter) startRefreshLoop(ctx context.Context, ticks <-chan time.Time) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				c.refresh()
			}
		}
	}()
	return done
}

func (c *bootTimeConverter) wallTimeFromBootTime(ts uint64) types.Time {
	if ts == 0 {
		return types.Time(c.wallNow())
	}
	return types.Time(c.mapping.Load().eval(int64(ts)))
}

var defaultBootTimeConverter *bootTimeConverter

func init() {
	c, err := newBootTimeConverter(systemWallNow, systemBootNow)
	if err != nil {
		panic(err)
	}
	defaultBootTimeConverter = c
	ticker := time.NewTicker(bootOffsetRefreshInterval)
	defaultBootTimeConverter.startRefreshLoop(context.Background(), ticker.C)
}

// WallTimeFromBootTime converts a time from bpf_ktime_get_boot_ns() to the
// wall time with nano precision.
//
// Example:
//
//	fmt.Printf("Time: %s\n", WallTimeFromBootTime(ts).String())
//
// would display:
//
//	Time: 2022-12-15T16:49:00.452371948+01:00
//
// Shell command to convert the number to a date:
//
//	$ date -d @$(echo 1671447636499110634/1000000000|bc -l) +"%d-%m-%Y %H:%M:%S:%N"
//	19-12-2022 12:00:36:499110634
//
// bpf_ktime_get_boot_ns was added in Linux 5.7. If not available and the BPF
// program returns 0, just get the timestamp in userspace.
func WallTimeFromBootTime(ts uint64) types.Time {
	return defaultBootTimeConverter.wallTimeFromBootTime(ts)
}

// HasBpfKtimeGetBootNs returns true if bpf_ktime_get_boot_ns is available
func HasBpfKtimeGetBootNs() bool {
	// We only care about the helper, hence test with ebpf.SocketFilter that exist in all
	// kernels that support ebpf.
	err := features.HaveProgramHelper(ebpf.SocketFilter, asm.FnKtimeGetBootNs)
	return err == nil
}

// removeBpfKtimeGetBootNs removes calls to bpf_ktime_get_boot_ns and replaces
// it by an assignment to zero
func removeBpfKtimeGetBootNs(p *ebpf.ProgramSpec) {
	iter := p.Instructions.Iterate()

	for iter.Next() {
		in := iter.Ins

		if in.OpCode.Class().IsJump() &&
			in.OpCode.JumpOp() == asm.Call &&
			in.Constant == int64(asm.FnKtimeGetBootNs) {
			// reset timestamp to zero
			in.OpCode = asm.Mov.Op(asm.ImmSource)
			in.Dst = asm.R0
			in.Constant = 0
		}
	}
}

// FixBpfKtimeGetBootNs checks if bpf_ktime_get_boot_ns is supported by the
// kernel and removes it if not
func FixBpfKtimeGetBootNs(programSpecs map[string]*ebpf.ProgramSpec) {
	if HasBpfKtimeGetBootNs() {
		return
	}

	for _, s := range programSpecs {
		removeBpfKtimeGetBootNs(s)
	}
}

func FreezeMaps(maps ...*ebpf.Map) error {
	for _, m := range maps {
		if err := m.Freeze(); err != nil {
			if info, _ := m.Info(); info != nil {
				return fmt.Errorf("freezing map %s: %w", info.Name, err)
			}
			return fmt.Errorf("freezing map: %w", err)
		}
	}

	return nil
}
