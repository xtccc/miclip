package lyra

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"time"
)

// KCP-lite transport constants, matching transport.rs.
const (
	transportMTU        = 1200
	transportPayloadMTU = transportMTU - kcpHeaderSize
	transportLimit      = 131072
	transportWindow     = 128
	transportRetransmit = 350 * time.Millisecond
	transportPoll       = 250 * time.Millisecond
	transportPeerBody   = 4096
)

type outboundSegment struct {
	body     []byte
	fragment byte
	sent     time.Time
}

type inboundSegment struct {
	fragment byte
	body     []byte
}

// transport is a single-peer reliable UDP message channel. It is not safe for
// concurrent use: one session goroutine owns every method. The only exception
// is close, which may be called from another goroutine to interrupt a blocked
// read (for example when the discovered endpoint changes).
type transport struct {
	conn  *net.UDPConn
	write func([]byte) error
	now   func() time.Time
	start time.Time

	sendNext    uint32
	receiveNext uint32
	outbound    map[uint32]*outboundSegment
	incoming    map[uint32]inboundSegment
	partial     []byte
	// fragmentsLeft is -1 when no message is being reassembled, otherwise the
	// fragment number the next in-order segment must carry.
	fragmentsLeft int
	ready         [][]byte
}

func newTransport(conn *net.UDPConn) *transport {
	t := newTransportWriter(func(packet []byte) error {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := conn.Write(packet)
		return err
	})
	t.conn = conn
	return t
}

func newTransportWriter(write func([]byte) error) *transport {
	return &transport{
		write:         write,
		now:           time.Now,
		start:         time.Now(),
		outbound:      make(map[uint32]*outboundSegment),
		incoming:      make(map[uint32]inboundSegment),
		fragmentsLeft: -1,
	}
}

func (t *transport) close() error {
	if t.conn == nil {
		return nil
	}
	return t.conn.Close()
}

// send fragments a message into the send window and transmits what it can.
func (t *transport) send(body []byte) error {
	if len(body) == 0 || len(body) > transportLimit {
		return fmt.Errorf("lyra: negotiation message size %d out of range", len(body))
	}
	count := (len(body) + transportPayloadMTU - 1) / transportPayloadMTU
	if len(t.outbound)+count > transportWindow {
		return errors.New("lyra: negotiation send window full")
	}
	if uint64(t.sendNext)+uint64(count) > 0xffffffff {
		return errors.New("lyra: negotiation sequence exhausted")
	}
	for i, fragment := 0, 0; i < len(body); i, fragment = i+transportPayloadMTU, fragment+1 {
		end := i + transportPayloadMTU
		if end > len(body) {
			end = len(body)
		}
		chunk := make([]byte, end-i)
		copy(chunk, body[i:end])
		t.outbound[t.sendNext] = &outboundSegment{
			body:     chunk,
			fragment: byte(count - fragment - 1),
		}
		t.sendNext++
	}
	return t.flush()
}

// flush retransmits unacknowledged segments whose 350ms timer expired.
func (t *transport) flush() error {
	if len(t.outbound) == 0 {
		return nil
	}
	now := t.now()
	keys := make([]uint32, 0, len(t.outbound))
	for sn := range t.outbound {
		keys = append(keys, sn)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, sn := range keys {
		segment := t.outbound[sn]
		if !segment.sent.IsZero() && now.Sub(segment.sent) < transportRetransmit {
			continue
		}
		packet := kcpPacket(
			kcpCommandPush,
			segment.fragment,
			uint32(now.Sub(t.start).Milliseconds()),
			sn,
			t.receiveNext,
			segment.body,
		)
		if err := t.write(packet); err != nil {
			return err
		}
		segment.sent = now
	}
	return nil
}

// ingest applies one datagram worth of segments. Malformed packets are
// ignored (as in transport.rs); protocol violations from an otherwise valid
// peer terminate the session so buffered state stays bounded.
func (t *transport) ingest(input []byte) error {
	segments, err := parseSegments(input)
	if err != nil {
		return nil
	}
	for _, segment := range segments {
		switch segment.command {
		case kcpCommandAck:
			delete(t.outbound, segment.sequence)
		case kcpCommandWask:
			if err := t.write(kcpPacket(kcpCommandWin, 0, 0, 0, t.receiveNext, nil)); err != nil {
				return err
			}
		case kcpCommandPush:
			// Match transport.rs: acknowledge every segment that is either
			// already delivered or inside the receive window, even duplicates.
			// A lost ack must not leave the peer retransmitting forever.
			if segment.sequence >= t.receiveNext && segment.sequence-t.receiveNext >= transportWindow {
				continue
			}
			if segment.sequence >= t.receiveNext {
				if len(segment.body) > transportPeerBody || segment.fragment >= transportWindow {
					return errors.New("lyra: peer segment exceeds negotiation window")
				}
				buffered := 0
				for _, pending := range t.incoming {
					buffered += len(pending.body)
				}
				if buffered+len(segment.body) > transportLimit {
					return errors.New("lyra: peer receive buffer exceeds negotiation limit")
				}
				if _, exists := t.incoming[segment.sequence]; !exists {
					body := make([]byte, len(segment.body))
					copy(body, segment.body)
					t.incoming[segment.sequence] = inboundSegment{
						fragment: segment.fragment,
						body:     body,
					}
				}
				if err := t.deliverInOrder(); err != nil {
					return err
				}
			}
			ack := kcpPacket(kcpCommandAck, 0, segment.timestamp, segment.sequence, t.receiveNext, nil)
			if err := t.write(ack); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *transport) deliverInOrder() error {
	for {
		segment, ok := t.incoming[t.receiveNext]
		if !ok {
			return nil
		}
		if t.fragmentsLeft >= 0 && int(segment.fragment) != t.fragmentsLeft {
			return errors.New("lyra: invalid negotiation fragment sequence")
		}
		if len(t.partial)+len(segment.body) > transportLimit {
			return errors.New("lyra: peer message exceeds negotiation limit")
		}
		t.partial = append(t.partial, segment.body...)
		delete(t.incoming, t.receiveNext)
		if t.receiveNext == 0xffffffff {
			return errors.New("lyra: peer sequence exhausted")
		}
		t.receiveNext++
		if segment.fragment == 0 {
			if len(t.ready) >= kcpReceiveLimit {
				return errors.New("lyra: peer message queue full")
			}
			message := make([]byte, len(t.partial))
			copy(message, t.partial)
			t.ready = append(t.ready, message)
			t.partial = nil
			t.fragmentsLeft = -1
		} else {
			t.fragmentsLeft = int(segment.fragment) - 1
		}
	}
}

// receive returns the next complete message, or nil when deadline passes.
// It retransmits and polls the socket at most every 250ms so callers can
// enforce their own idle/handshake timeouts.
func (t *transport) receive(deadline time.Time) ([]byte, error) {
	if t.conn == nil {
		return nil, errors.New("lyra: transport has no socket")
	}
	buffer := make([]byte, 65535)
	for {
		if len(t.ready) > 0 {
			message := t.ready[0]
			t.ready = t.ready[1:]
			return message, nil
		}
		now := t.now()
		if !now.Before(deadline) {
			return nil, nil
		}
		if err := t.flush(); err != nil {
			return nil, err
		}
		wait := deadline.Sub(now)
		if wait > transportPoll {
			wait = transportPoll
		}
		if err := t.conn.SetReadDeadline(now.Add(wait)); err != nil {
			return nil, err
		}
		n, err := t.conn.Read(buffer)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return nil, err
		}
		if err := t.ingest(buffer[:n]); err != nil {
			return nil, err
		}
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
