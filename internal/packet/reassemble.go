package packet

import (
	"net/netip"
	"slices"
	"time"
)

// Limits of the Reassembler.
const (
	// FragTimeout is how long the pieces of one packet are kept waiting
	// for the rest, as RFC 8200 allows.
	FragTimeout = 60 * time.Second
	// maxDatagram is the largest packet put back together.
	maxDatagram = 65535
)

type fragKey struct {
	src, dst netip.Addr
	id       uint32
}

type piece struct {
	off  int
	data []byte
	more bool
}

type pending struct {
	first  *Packet
	pieces []piece
	bytes  int
	cut    bool
	since  time.Time
}

// Reassembler puts fragmented packets back together. It keeps at most a
// fixed number of packets waiting; the oldest goes when room is needed.
type Reassembler struct {
	max  int
	pend map[fragKey]*pending
	// Dropped counts packets given up on: timed out, pushed out, too
	// large, or with overlapping pieces.
	Dropped int
}

// NewReassembler keeps up to limit packets waiting for their pieces; a
// limit below one means 1024.
func NewReassembler(limit int) *Reassembler {
	if limit < 1 {
		limit = 1024
	}
	return &Reassembler{max: limit, pend: map[fragKey]*pending{}}
}

// Add takes one decoded packet. A packet that is not a fragment comes
// straight back. A fragment is held until its packet is whole; then the
// whole packet comes back with the chain parsed past the fragment header.
func (r *Reassembler) Add(at time.Time, p Packet) (Packet, bool) {
	if p.Frag == nil {
		return p, true
	}
	k := fragKey{p.Src, p.Dst, p.Frag.ID}
	w := r.pend[k]
	if w == nil {
		r.expire(at)
		w = &pending{since: at}
		r.pend[k] = w
	}
	for _, x := range w.pieces {
		if p.Frag.Offset < x.off+len(x.data) && x.off < p.Frag.Offset+len(p.Payload) {
			// Overlapping pieces are dropped whole (RFC 5722).
			delete(r.pend, k)
			r.Dropped++
			return Packet{}, false
		}
	}
	// Readers reuse their buffers; keep a copy.
	w.pieces = append(w.pieces, piece{p.Frag.Offset, append([]byte(nil), p.Payload...), p.Frag.More})
	w.bytes += len(p.Payload)
	w.cut = w.cut || p.Cut
	if p.Frag.Offset == 0 {
		first := p
		w.first = &first
	}
	if w.bytes > maxDatagram || p.Frag.Offset+len(p.Payload) > maxDatagram {
		delete(r.pend, k)
		r.Dropped++
		return Packet{}, false
	}
	data, ok := w.whole()
	if !ok {
		return Packet{}, false
	}
	delete(r.pend, k)
	out := *w.first
	out.Fragments = len(w.pieces)
	out.Cut = w.cut
	out.Payload = nil
	if err := out.chain(w.first.Proto, data); err != nil {
		r.Dropped++
		return Packet{}, false
	}
	return out, true
}

// whole returns the data when every piece from the first to the last is
// there without gaps.
func (w *pending) whole() ([]byte, bool) {
	if w.first == nil {
		return nil, false
	}
	slices.SortFunc(w.pieces, func(a, b piece) int { return a.off - b.off })
	end := 0
	for _, x := range w.pieces {
		if x.off != end {
			return nil, false
		}
		end += len(x.data)
	}
	if w.pieces[len(w.pieces)-1].more {
		return nil, false
	}
	data := make([]byte, 0, end)
	for _, x := range w.pieces {
		data = append(data, x.data...)
	}
	return data, true
}

// expire drops packets that waited too long, then the oldest one if there
// is still no room.
func (r *Reassembler) expire(now time.Time) {
	var oldest fragKey
	var at time.Time
	for k, w := range r.pend {
		if now.Sub(w.since) > FragTimeout {
			delete(r.pend, k)
			r.Dropped++
			continue
		}
		if at.IsZero() || w.since.Before(at) {
			oldest, at = k, w.since
		}
	}
	if len(r.pend) >= r.max && !at.IsZero() {
		delete(r.pend, oldest)
		r.Dropped++
	}
}

// Waiting is the number of packets held for missing pieces.
func (r *Reassembler) Waiting() int { return len(r.pend) }
