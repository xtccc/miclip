package lyra

import (
	"fmt"
	"unicode/utf8"
)

const (
	clipboardTopicName = "topic.name:universalClipboard"
	clipboardInlineMax = 2048
)

// clipboardAdvertisement is one decoded universalClipboard topic record.
// base[0] carries sequence<<1 | advanced and base[1:] carries the MIME list.
type clipboardAdvertisement struct {
	sequence uint8
	advanced bool
	mimes    []byte
	extended []byte
}

// clipboarTextQuery identifies one text/html request on the SDK channel.
type clipboarTextQuery struct {
	item int
	code byte
}

func (a clipboardAdvertisement) describe() string {
	return fmt.Sprintf("seq=%d advanced=%t mimes=%x ext=%dB", a.sequence, a.advanced, a.mimes, len(a.extended))
}

// parseClipboardAdvertisements decodes all clipboard topics in a
// MessageCenter raw topic packet, including dynamic 255/254 registrations.
func parseClipboardAdvertisements(packet []byte) ([]clipboardAdvertisement, error) {
	topics, err := decodeTopics(packet)
	if err != nil {
		return nil, err
	}
	active := false
	var out []clipboardAdvertisement
	for _, t := range topics {
		if t.id == 255 {
			active = false
			if len(t.extension) >= 3 && t.extension[0] == 0 && t.extension[1] == 2 {
				nameLength := int(t.extension[2])
				if 3+nameLength <= len(t.extension) && string(t.extension[3:3+nameLength]) == clipboardTopicName {
					active = true
				}
			}
			continue
		}
		if t.id != clipboardTopic && !(t.id == 254 && active) {
			continue
		}
		if len(t.base) < 2 {
			continue
		}
		out = append(out, clipboardAdvertisement{
			sequence: t.base[0] >> 1,
			advanced: t.base[0]&1 != 0,
			mimes:    append([]byte(nil), t.base[1:]...),
			extended: append([]byte(nil), t.extension...),
		})
	}
	return out, nil
}

// inlineText mirrors HyperClix inline_content for plain text: only a
// non-advanced single TEXT advertisement with a short UTF-8 extension is
// delivered inline. Everything else (including BOTH text/html) must be
// fetched through the SDK channel.
func (a clipboardAdvertisement) inlineText() (string, bool) {
	if !a.inlineCandidate() || a.mimes[0] != clipboardMimeText {
		return "", false
	}
	if !utf8.Valid(a.extended) {
		return "", false
	}
	return string(a.extended), true
}

func (a clipboardAdvertisement) inlineHTML() (string, bool) {
	if !a.inlineCandidate() || a.mimes[0] != clipboardMimeHTML {
		return "", false
	}
	if !utf8.Valid(a.extended) {
		return "", false
	}
	return string(a.extended), true
}

func (a clipboardAdvertisement) inlineCandidate() bool {
	return !a.advanced && len(a.mimes) == 1 && len(a.extended) > 0 && len(a.extended) < clipboardInlineMax
}

// textQueries returns the ordered SDK-channel requests that can yield plain
// text for this advertisement. TEXT needs one request; BOTH asks for its text
// representation first and then its HTML representation, matching the
// reference fetch loop. HTML-only and file/image-only advertisements produce
// no plain-text plan.
func (a clipboardAdvertisement) textQueries() []clipboarTextQuery {
	for index, code := range a.mimes {
		switch code {
		case clipboardMimeText:
			return []clipboarTextQuery{{item: index, code: clipboardMimeText}}
		case clipboardMimeBoth:
			return []clipboarTextQuery{
				{item: index, code: clipboardMimeText},
				{item: index, code: clipboardMimeHTML},
			}
		}
	}
	return nil
}

// clipboardDelivery is the decoded clipboard outcome of one networking payload.
type clipboardDelivery struct {
	text        string
	gotText     bool
	unsupported bool
	detail      string
	fetch       *clipboardAdvertisement
}

// decodeClipboardDelivery decodes the raw networking plaintext (module byte +
// MessageCenter networking frame). It selects the last universalClipboard
// topic and classifies it as inline text, SDK-channel fetch, or unsupported.
func decodeClipboardDelivery(payload []byte) clipboardDelivery {
	if len(payload) == 0 || payload[0] != 1 {
		return clipboardDelivery{}
	}
	networking := payload[1:]
	if !containsIntegerField(networking, 1, 4) {
		return clipboardDelivery{}
	}
	message, ok := bytesField(networking, 8)
	if !ok {
		return clipboardDelivery{}
	}
	packet, ok := bytesField(message, 1)
	if !ok {
		return clipboardDelivery{}
	}
	ads, err := parseClipboardAdvertisements(packet)
	if err != nil || len(ads) == 0 {
		return clipboardDelivery{}
	}
	ad := ads[len(ads)-1]
	if text, ok := ad.inlineText(); ok {
		return clipboardDelivery{text: text, gotText: true}
	}
	if _, ok := ad.inlineHTML(); ok {
		return clipboardDelivery{unsupported: true, detail: "inline html only (" + ad.describe() + ")"}
	}
	if queries := ad.textQueries(); len(queries) > 0 {
		copy := ad
		return clipboardDelivery{fetch: &copy}
	}
	return clipboardDelivery{unsupported: true, detail: ad.describe()}
}
