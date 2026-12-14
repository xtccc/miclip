package lyra

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// Bounded decoder/encoder for message-center clipboard topics, mirroring
// message_center.rs. Only inline text is produced; file/image lazy offers are
// deliberately treated as "unsupported" so they never become an empty
// clipboard.

const (
	clipboardTopic = 2
	clipboardMime  = 236
	maxInlineText  = 3072
	maxTopicPacket = 131072
	maxTopics      = 256
)

var errMessageCenter = errors.New("lyra: malformed message-center packet")

// topic is one topic record inside a message-center packet.
type topic struct {
	id        uint8
	sequence  uint8
	base      []byte
	extension []byte
}

func takeBytes(input *[]byte, length int) ([]byte, bool) {
	if length < 0 || length > len(*input) {
		return nil, false
	}
	part := (*input)[:length]
	*input = (*input)[length:]
	return part, true
}

// decodeTopics decodes the compact topic list. Topic 2 is the static
// universalClipboard topic; 255 registers a dynamic topic name and 254 refers
// to the most recently registered dynamic topic (used by newer phones for
// rich clipboard metadata). A dynamic registration record must at least carry
// the two-byte prefix, the name length and the name itself, otherwise the
// packet is treated as truncated.
func decodeTopics(packet []byte) ([]topic, error) {
	if len(packet) > maxTopicPacket {
		return nil, errMessageCenter
	}
	input := packet
	flags, ok := takeBytes(&input, 1)
	if !ok || flags[0] != 0 {
		// Only the uncompressed MessageCenter transport is supported.
		return nil, errMessageCenter
	}
	if len(input) == 0 {
		return nil, errMessageCenter
	}
	var topics []topic
	for len(input) > 0 {
		if len(topics) == maxTopics {
			return nil, errMessageCenter
		}
		header, ok := takeBytes(&input, 2)
		if !ok {
			return nil, errMessageCenter
		}
		id := header[0]
		base, ok := takeBytes(&input, int(header[1]>>4))
		if !ok {
			return nil, errMessageCenter
		}
		lowBytes, ok := takeBytes(&input, 1)
		if !ok {
			return nil, errMessageCenter
		}
		low := lowBytes[0]
		length := int(low)
		if low&0x80 != 0 {
			highBytes, ok := takeBytes(&input, 1)
			if !ok {
				return nil, errMessageCenter
			}
			high := highBytes[0]
			// This format uses at most two seven-bit groups.
			if high&0x80 != 0 {
				return nil, errMessageCenter
			}
			length = int(low&0x7f) | int(high)<<7
		}
		extension, ok := takeBytes(&input, length)
		if !ok {
			return nil, errMessageCenter
		}
		if id == 255 {
			if len(extension) < 3 {
				return nil, errMessageCenter
			}
			nameLength := int(extension[2])
			if 3+nameLength > len(extension) {
				return nil, errMessageCenter
			}
		}
		topics = append(topics, topic{
			id:        id,
			sequence:  header[1] & 15,
			base:      base,
			extension: extension,
		})
	}
	return topics, nil
}

// shortText returns the inline text if this is a plain universalClipboard
// text topic. Anything else (files, images, other mime types) is unsupported.
func (t topic) shortText() (string, bool) {
	if t.id != clipboardTopic || len(t.base) != 2 {
		return "", false
	}
	if t.base[0]&1 != 0 || t.base[1] != clipboardMime {
		return "", false
	}
	if !utf8.Valid(t.extension) {
		return "", false
	}
	return string(t.extension), true
}

type clipboardEvent int

const (
	clipboardNone clipboardEvent = iota
	clipboardText
	clipboardUnsupported
)

// decodeClipboardEvent finds the last universalClipboard topic in a
// networking payload. It separates "not a clipboard message" (none) from
// "clipboard content we cannot represent as text" (unsupported).
func decodeClipboardEvent(payload []byte) (string, clipboardEvent) {
	text, kind, _ := decodeClipboardEventDetailed(payload)
	return text, kind
}

// decodeClipboardEventDetailed is decodeClipboardEvent with a diagnostic
// description of the rejected clipboard topic, for logs only.
func decodeClipboardEventDetailed(payload []byte) (string, clipboardEvent, string) {
	if len(payload) == 0 || payload[0] != 1 {
		return "", clipboardNone, ""
	}
	networking := payload[1:]
	if !containsIntegerField(networking, 1, 4) {
		return "", clipboardNone, ""
	}
	message, ok := bytesField(networking, 8)
	if !ok {
		return "", clipboardNone, ""
	}
	packet, ok := bytesField(message, 1)
	if !ok {
		return "", clipboardNone, ""
	}
	topics, err := decodeTopics(packet)
	if err != nil {
		return "", clipboardNone, ""
	}
	for i := len(topics) - 1; i >= 0; i-- {
		t := topics[i]
		if t.id != clipboardTopic {
			continue
		}
		if text, ok := t.shortText(); ok {
			return text, clipboardText, ""
		}
		prefix := t.extension
		if len(prefix) > 32 {
			prefix = prefix[:32]
		}
		sample := packet
		if len(sample) > 128 {
			sample = sample[:128]
		}
		reason := fmt.Sprintf("id=%d seq=%d base=%x ext=%dB utf8=%t prefix=%x packet=%x",
			t.id, t.sequence, t.base, len(t.extension), utf8.Valid(t.extension), prefix, sample)
		return "", clipboardUnsupported, reason
	}
	return "", clipboardNone, ""
}

// textPayload builds the networking module envelope for one inline UTF-8
// text item:
//
//	[1] field 1 = 4, field 8 = { field 1 = message-center packet }
//
// The topic base is [sequence<<1, 236]; extension is the UTF-8 text.
func textPayload(text string, sequence uint8) ([]byte, error) {
	if len(text) == 0 || len(text) > maxInlineText {
		return nil, errMessageCenter
	}
	packet := []byte{
		0,
		clipboardTopic,
		0x20 | (sequence & 15),
		(sequence & 127) << 1,
		clipboardMime,
	}
	length := len(text)
	if length < 128 {
		packet = append(packet, byte(length))
	} else {
		packet = append(packet, byte(length&127)|0x80, byte(length>>7))
	}
	packet = append(packet, text...)

	payload := []byte{1}
	payload = appendIntegerField(payload, 1, 4)
	payload = appendBytesField(payload, 8, appendBytesField(nil, 1, packet))
	return payload, nil
}

// topicName mirrors message_center.rs's diagnostic names.
func topicName(id uint8) string {
	switch id {
	case 1:
		return "power"
	case clipboardTopic:
		return "universalClipboard"
	case 3:
		return "relay"
	case 4:
		return "handoff"
	case 5:
		return "notify"
	default:
		return "unknown"
	}
}
