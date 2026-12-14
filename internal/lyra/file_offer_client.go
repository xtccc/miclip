package lyra

import (
	"context"
	"errors"
)

// OfferClipboardFiles publishes a lazy file offer to every authenticated
// phone. Files are opened and pinned now; a later phone request is served from
// the snapshot only if the files remain unchanged. A missing session is not an
// error: the offer is kept and announced when a session authenticates.
func (c *Client) OfferClipboardFiles(ctx context.Context, paths []string) error {
	if c == nil {
		return errors.New("lyra: nil client")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return c.offerContent(func(sequence uint8) (*clipboardOffer, error) {
		return newClipboardFilesOffer(paths, sequence)
	})
}

// OfferClipboardImage publishes an image snapshot (PNG bytes) as a lazy
// single-item file offer.
func (c *Client) OfferClipboardImage(ctx context.Context, png []byte) error {
	if c == nil {
		return errors.New("lyra: nil client")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return c.offerContent(func(sequence uint8) (*clipboardOffer, error) {
		return newClipboardImageOffer(png, sequence)
	})
}

func (c *Client) offerContent(build func(uint8) (*clipboardOffer, error)) error {
	c.offerMu.Lock()
	sequence := (c.offerSeq % 127) + 1
	offer, err := build(sequence)
	if err != nil {
		c.offerMu.Unlock()
		return err
	}
	c.offerSeq = sequence
	old := c.offer
	c.offer = offer
	if old != nil {
		old.markExpired()
	}
	c.offerMu.Unlock()
	if old != nil {
		old.release()
	}

	c.mu.Lock()
	sessions := make([]*session, 0, len(c.devices))
	for _, device := range c.devices {
		if device.session != nil {
			sessions = append(sessions, device.session)
		}
	}
	c.mu.Unlock()

	announced := 0
	for _, sess := range sessions {
		sess.expireInboundFileService()
		if err := sess.announceOffer(offer); err != nil {
			if errors.Is(err, errClipboardSessionIdle) {
				continue
			}
			c.logf("lyra: announcing clipboard offer seq=%d to %s failed: %v", offer.sequence, sess.id, err)
			continue
		}
		announced++
	}
	if announced == 0 {
		c.logf("lyra: clipboard offer seq=%d (%d item(s), %d bytes) stored; no connected phone",
			offer.sequence, len(offer.files), offer.totalBytes())
	} else {
		c.logf("lyra: clipboard offer seq=%d (%d item(s), %d bytes) announced to %d phone(s)",
			offer.sequence, len(offer.files), offer.totalBytes(), announced)
	}
	return nil
}

// acquireCurrentOffer returns a retained reference to the live offer, or nil
// when there is no offer or the latest one has expired.
func (c *Client) acquireCurrentOffer() *clipboardOffer {
	if c == nil {
		return nil
	}
	c.offerMu.Lock()
	defer c.offerMu.Unlock()
	if c.offer == nil || c.offer.isExpired() {
		return nil
	}
	if !c.offer.retain() {
		return nil
	}
	return c.offer
}

var errClipboardSessionIdle = errors.New("lyra: session is not connected")

func (s *session) announceOffer(offer *clipboardOffer) error {
	if offer == nil || offer.isExpired() {
		return errors.New("lyra: clipboard offer expired")
	}
	payload, err := offer.announcement()
	if err != nil {
		return err
	}
	s.mu.Lock()
	if !s.connected || len(s.key) != 32 {
		s.mu.Unlock()
		return errClipboardSessionIdle
	}
	key := append([]byte(nil), s.key...)
	generation := s.generation
	s.mu.Unlock()
	frame, err := encryptedPayload(key, payload)
	if err != nil {
		return err
	}
	select {
	case s.out <- queuedFrame{data: frame, generation: generation}:
	default:
		return errors.New("lyra: session send queue is full")
	}
	s.mu.Lock()
	if s.generation == generation {
		s.offerSeqSent = offer.sequence
	}
	s.mu.Unlock()
	return nil
}

// announceCurrentOffer is called after each successful authentication so a
// copy made while disconnected is available once the phone reconnects.
func (s *session) announceCurrentOffer() {
	if s == nil || s.client == nil {
		return
	}
	c := s.client
	c.offerMu.Lock()
	offer := c.offer
	if offer != nil && !offer.retain() {
		offer = nil
	}
	c.offerMu.Unlock()
	if offer == nil {
		return
	}
	defer offer.release()
	s.mu.Lock()
	already := s.offerSeqSent == offer.sequence
	connected := s.connected
	s.mu.Unlock()
	if already || !connected {
		return
	}
	if err := s.announceOffer(offer); err != nil {
		if !errors.Is(err, errClipboardSessionIdle) {
			c.logf("lyra: announcing clipboard offer seq=%d to %s failed: %v", offer.sequence, s.id, err)
		}
		return
	}
	c.logf("lyra: clipboard offer seq=%d re-announced to %s after connect", offer.sequence, s.id)
}
