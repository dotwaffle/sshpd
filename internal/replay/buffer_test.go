package replay

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestPartialAcknowledgmentAndRewind(t *testing.T) {
	t.Parallel()
	var b Buffer
	capacity, ok := b.RequiredCapacity(6, 256)
	if !ok {
		t.Fatal("capacity")
	}
	b.Append([]byte("abcdef"), capacity)
	if err := b.Acknowledge(2); err != nil {
		t.Fatal(err)
	}
	for _, pos := range []uint64{0, 1, 7, math.MaxUint64} {
		if err := b.Acknowledge(pos); !errors.Is(err, ErrPosition) {
			t.Fatalf("accepted position %d", pos)
		}
	}
	p, err := b.ReadAt(3, 2)
	if err != nil || string(p) != "de" {
		t.Fatalf("replay %q: %v", p, err)
	}
	if b.Base() != 2 || b.End() != 6 || b.Capacity() == 0 {
		t.Fatalf("range %d..%d capacity %d", b.Base(), b.End(), b.Capacity())
	}
	if err := b.Acknowledge(6); err != nil {
		t.Fatal(err)
	}
	if b.Capacity() != 0 || b.End() != 6 {
		t.Fatal("empty buffer did not release allocation")
	}
	capacity, ok = b.RequiredCapacity(1, 1)
	if !ok || capacity != 1 {
		t.Fatal("small cap")
	}
	b.Append([]byte("g"), capacity)
	if _, ok := b.RequiredCapacity(1, 1); ok {
		t.Fatal("exceeded cap")
	}
	if _, err := b.ReadAt(6, -1); !errors.Is(err, ErrPosition) {
		t.Fatal("negative read size accepted")
	}
}

func TestCounterOverflow(t *testing.T) {
	t.Parallel()
	b := Buffer{base: math.MaxUint64}
	if _, ok := b.RequiredCapacity(1, 128); ok {
		t.Fatal("stream counter wrapped")
	}
}

func TestWrapAroundAndPipelinedShrink(t *testing.T) {
	t.Parallel()
	var b Buffer
	var want []byte
	const limit = 1 << 20
	for round := range 256 {
		chunk := make([]byte, 256)
		for i := range chunk {
			chunk[i] = byte((round + i) & 0xff)
		}
		capacity, ok := b.RequiredCapacity(len(chunk), limit)
		if !ok {
			t.Fatalf("round %d: capacity refused", round)
		}
		b.Append(chunk, capacity)
		want = append(want, chunk...)
	}
	if b.Capacity() < 65536 {
		t.Fatalf("expected peak capacity >= 65536, got %d", b.Capacity())
	}
	// Acknowledge all but 256 bytes while keeping traffic in flight.
	keep := 256
	if err := b.Acknowledge(uint64(len(want) - keep)); err != nil {
		t.Fatal(err)
	}
	if b.Capacity() > 1024 {
		t.Fatalf("pipelined buffer did not shrink: capacity=%d len=%d", b.Capacity(), b.Len())
	}
	got, err := b.ReadAt(b.Base(), keep)
	if err != nil || !bytes.Equal(got, want[len(want)-keep:]) {
		t.Fatalf("retained suffix mismatch: err=%v", err)
	}
	// Wrap around the ring buffer repeatedly without draining to zero.
	tailWant := append([]byte(nil), want[len(want)-keep:]...)
	for round := range 20 {
		chunk := make([]byte, 200)
		for i := range chunk {
			chunk[i] = byte((round*7 + i) & 0xff)
		}
		capacity, ok := b.RequiredCapacity(len(chunk), limit)
		if !ok {
			t.Fatalf("wrap round %d: capacity refused", round)
		}
		b.Append(chunk, capacity)
		tailWant = append(tailWant, chunk...)
		if ackErr := b.Acknowledge(b.Base() + 180); ackErr != nil {
			t.Fatal(ackErr)
		}
		tailWant = tailWant[180:]
		got, err = b.ReadAt(b.Base(), b.Len())
		if err != nil || !bytes.Equal(got, tailWant) {
			t.Fatalf("wrap round %d: content mismatch (len=%d want=%d err=%v)", round, len(got), len(tailWant), err)
		}
	}
}
