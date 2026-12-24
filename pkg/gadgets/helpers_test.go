//go:build !withoutebpf

package gadgets

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBootTimeConverter_ForwardJump(t *testing.T) {
	var bootNs atomic.Int64
	var wallNs atomic.Int64
	baseBoot := int64(1000 * time.Second)
	baseWall := int64(1700000000 * time.Second)
	bootNs.Store(baseBoot)
	wallNs.Store(baseWall)

	c, err := newBootTimeConverter(wallNs.Load, func() (int64, error) {
		return bootNs.Load(), nil
	})
	if err != nil {
		t.Fatalf("newBootTimeConverter: %v", err)
	}

	ev0 := int64(c.wallTimeFromBootTime(uint64(baseBoot)))
	if ev0 != baseWall {
		t.Fatalf("ev0=%d want %d", ev0, baseWall)
	}

	jump := int64(4 * time.Hour)
	step := int64(time.Second)
	bootNs.Store(baseBoot + step)
	wallNs.Store(baseWall + step + jump)
	c.refresh()

	ev1 := int64(c.wallTimeFromBootTime(uint64(baseBoot + step)))
	want := baseWall + step + jump
	if ev1 != want {
		t.Fatalf("ev1=%d want %d", ev1, want)
	}
	if ev1 <= ev0 {
		t.Fatalf("order inverted across forward jump: ev0=%d ev1=%d", ev0, ev1)
	}
}

func TestBootTimeConverter_SmallBackwardNTPStepPreservesOrderAndConverges(t *testing.T) {
	var bootNs atomic.Int64
	var wallNs atomic.Int64
	baseBoot := int64(2000 * time.Second)
	baseWall := int64(1700001000 * time.Second)
	bootNs.Store(baseBoot)
	wallNs.Store(baseWall)

	c, err := newBootTimeConverter(wallNs.Load, func() (int64, error) {
		return bootNs.Load(), nil
	})
	if err != nil {
		t.Fatalf("newBootTimeConverter: %v", err)
	}

	evBefore := int64(c.wallTimeFromBootTime(uint64(baseBoot - int64(time.Millisecond))))

	back := int64(100 * time.Millisecond)
	step := int64(500 * time.Millisecond)
	bootAtStep := baseBoot + step
	wallAtStep := baseWall + step - back
	bootNs.Store(bootAtStep)
	wallNs.Store(wallAtStep)
	c.refresh()

	evAt := int64(c.wallTimeFromBootTime(uint64(bootAtStep)))
	evPlus10 := int64(c.wallTimeFromBootTime(uint64(bootAtStep + int64(10*time.Millisecond))))
	evPlus50 := int64(c.wallTimeFromBootTime(uint64(bootAtStep + int64(50*time.Millisecond))))
	evPlus200 := int64(c.wallTimeFromBootTime(uint64(bootAtStep + int64(200*time.Millisecond))))
	evPlus500 := int64(c.wallTimeFromBootTime(uint64(bootAtStep + int64(500*time.Millisecond))))

	seq := []int64{evBefore, evAt, evPlus10, evPlus50, evPlus200, evPlus500}
	for i := 1; i < len(seq); i++ {
		if seq[i] <= seq[i-1] {
			t.Fatalf("order inverted at index %d: %v", i, seq)
		}
	}

	want200 := wallAtStep + int64(200*time.Millisecond)
	if evPlus200 != want200 {
		t.Fatalf("evPlus200=%d want %d", evPlus200, want200)
	}
	want500 := wallAtStep + int64(500*time.Millisecond)
	if evPlus500 != want500 {
		t.Fatalf("evPlus500=%d want %d", evPlus500, want500)
	}

	bootNs.Store(bootAtStep + int64(500*time.Millisecond))
	wallNs.Store(wallAtStep + int64(500*time.Millisecond))
	c.refresh()

	if c.mapping.Load().anchorTs != 0 {
		t.Fatalf("expected converged ramp anchor to clear, got %d", c.mapping.Load().anchorTs)
	}
}

func TestBootTimeConverter_SubDeadbandJitterIgnored(t *testing.T) {
	var bootNs atomic.Int64
	var wallNs atomic.Int64
	baseBoot := int64(3000 * time.Second)
	baseWall := int64(1700002000 * time.Second)
	bootNs.Store(baseBoot)
	wallNs.Store(baseWall)

	c, err := newBootTimeConverter(wallNs.Load, func() (int64, error) {
		return bootNs.Load(), nil
	})
	if err != nil {
		t.Fatalf("newBootTimeConverter: %v", err)
	}

	ts1 := uint64(baseBoot + int64(10*time.Millisecond))
	ts2 := uint64(baseBoot + int64(25*time.Millisecond))
	first := c.wallTimeFromBootTime(ts1)
	initPtr := c.mapping.Load()

	wobbles := []int64{200e3, -200e3, 150e3, -180e3, 500e3, -500e3}
	for _, w := range wobbles {
		bootNs.Store(baseBoot + int64(time.Second))
		wallNs.Store(baseWall + int64(time.Second) + w)
		c.refresh()
		if got := c.wallTimeFromBootTime(ts1); got != first {
			t.Fatalf("wobble %d changed output: got %d want %d", w, got, first)
		}
		if c.mapping.Load() != initPtr {
			t.Fatalf("wobble %d replaced mapping pointer", w)
		}
		if diff := int64(c.wallTimeFromBootTime(ts2) - first); diff != int64(ts2-ts1) {
			t.Fatalf("delta=%d want %d", diff, ts2-ts1)
		}
	}
}

func TestBootTimeConverter_ConcurrentRefresh(t *testing.T) {
	var bootNs atomic.Int64
	var wallNs atomic.Int64
	baseBoot := int64(4000 * time.Second)
	baseWall := int64(1700003000 * time.Second)
	bootNs.Store(baseBoot)
	wallNs.Store(baseWall)

	c, err := newBootTimeConverter(wallNs.Load, func() (int64, error) {
		return bootNs.Load(), nil
	})
	if err != nil {
		t.Fatalf("newBootTimeConverter: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time, 16)
	done := c.startRefreshLoop(ctx, ticks)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				_ = c.wallTimeFromBootTime(uint64(baseBoot + int64(id*1000+i)))
			}
		}(g)
	}

	deltas := []int64{200e3, -80e6, 0, int64(4 * time.Hour), -200e3, int64(-2 * time.Hour)}
	for i := 0; i < 50; i++ {
		b := baseBoot + int64(i)*int64(time.Second)
		bootNs.Store(b)
		wallNs.Store(baseWall + int64(i)*int64(time.Second) + deltas[i%len(deltas)])
		ticks <- time.Unix(0, b)
	}

	wg.Wait()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("refresh loop did not exit on context cancel")
	}

	if got := int64(c.wallTimeFromBootTime(0)); got != wallNs.Load() {
		t.Fatalf("ts=0 got %d want %d", got, wallNs.Load())
	}
}
