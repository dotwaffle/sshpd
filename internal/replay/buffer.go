// Package replay retains bytes until their absolute offsets are acknowledged.
package replay

import (
	"errors"
	"math"
)

const minBufferCapacity = 128

// ErrPosition indicates an acknowledgment outside the retained stream range.
var ErrPosition = errors.New("invalid replay position")

// Buffer is not safe for concurrent use. The owner accounts for Capacity.
type Buffer struct {
	base   uint64
	data   []byte
	head   int
	length int
}

// Base is the first retained byte offset.
func (b *Buffer) Base() uint64 { return b.base }

// End is the offset after the last retained byte.
func (b *Buffer) End() uint64 { return b.base + uint64(max(0, b.length)) }

// Len is the number of retained bytes.
func (b *Buffer) Len() int { return b.length }

// Capacity is the allocation held by this buffer.
func (b *Buffer) Capacity() int { return cap(b.data) }

// Allocated reports capacity as a byte count for memory-pressure accounting.
func (b *Buffer) Allocated() uint64 { return uint64(cap(b.data)) }

// RequiredCapacity calculates growth without allocating. Limit bounds capacity.
func (b *Buffer) RequiredCapacity(n, limit int) (int, bool) {
	if n < 0 || n > limit-b.length || uint64(n) > math.MaxUint64-b.End() {
		return 0, false
	}
	need := b.length + n
	if need <= cap(b.data) {
		return cap(b.data), true
	}
	c := max(minBufferCapacity, cap(b.data))
	for c < need {
		if c > limit/2 {
			c = limit
			break
		}
		c *= 2
	}
	return min(c, limit), true
}

func (b *Buffer) copyOut(dst []byte, offset int) {
	if len(dst) == 0 {
		return
	}
	start := (b.head + offset) % len(b.data)
	first := copy(dst, b.data[start:])
	copy(dst[first:], b.data[:len(dst)-first])
}

// Append adds bytes with the capacity previously approved by the owner.
func (b *Buffer) Append(p []byte, capacity int) {
	if len(p) == 0 {
		return
	}
	target := max(capacity, b.length+len(p))
	if target > len(b.data) {
		next := make([]byte, target)
		b.copyOut(next[:b.length], 0)
		b.data = next
		b.head = 0
	}
	tail := (b.head + b.length) % len(b.data)
	first := copy(b.data[tail:], p)
	copy(b.data, p[first:])
	b.length += len(p)
}

// Acknowledge discards bytes before pos and shrinks or releases excess capacity.
func (b *Buffer) Acknowledge(pos uint64) error {
	if pos < b.base || pos > b.End() {
		return ErrPosition
	}
	offset := pos - b.base
	if offset > math.MaxInt {
		return ErrPosition
	}
	n := int(offset)
	if n > 0 {
		b.head = (b.head + n) % len(b.data)
		b.length -= n
		b.base = pos
	}
	if b.length == 0 {
		b.data = nil
		b.head = 0
		return nil
	}
	if cap(b.data) > minBufferCapacity && b.length <= cap(b.data)/4 {
		c := max(minBufferCapacity, cap(b.data)/2)
		for c > minBufferCapacity && b.length <= c/4 {
			c /= 2
		}
		next := make([]byte, c)
		b.copyOut(next[:b.length], 0)
		b.data = next
		b.head = 0
	}
	return nil
}

// ReadAt copies at most size retained bytes starting at pos.
func (b *Buffer) ReadAt(pos uint64, size int) ([]byte, error) {
	if size < 0 || pos < b.base || pos > b.End() {
		return nil, ErrPosition
	}
	offset := pos - b.base
	if offset > math.MaxInt {
		return nil, ErrPosition
	}
	i := int(offset)
	n := min(size, b.length-i)
	if n == 0 {
		return nil, nil
	}
	out := make([]byte, n)
	b.copyOut(out, i)
	return out, nil
}
