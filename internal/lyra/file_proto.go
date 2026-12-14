package lyra

import (
	"errors"
	"fmt"
)

// Clipboard file request/response protobuf codecs (features.proto), matching
// mi-clip clipboard_files.rs::Offer::reply. The phone requests numeric item
// indices only; names come from our pinned offer.

type clipboardFileInfoEntry struct {
	index uint64
	name  string
	size  uint64
}

type clipboardReply struct {
	message  []byte
	file     *int
	kind     uint64
	items    int
	fileSize int64
}

func clipboardFieldKind(field wireField) bool {
	return field.wireType == 0
}

func clipboardNumber(fields []wireField, id uint32) (uint64, error) {
	var found *wireField
	for i := range fields {
		if fields[i].id != id {
			continue
		}
		if fieldIsIntegerOrBytes(fields[i]) {
			if found != nil {
				return 0, errors.New("lyra: duplicate clipboard field")
			}
			found = &fields[i]
		}
	}
	if found == nil {
		return 0, nil
	}
	if !clipboardFieldKind(*found) {
		return 0, errors.New("lyra: invalid clipboard integer")
	}
	return found.integer, nil
}

func fieldIsIntegerOrBytes(field wireField) bool {
	switch field.wireType {
	case 0, 1, 2, 5:
		return true
	}
	return false
}

func clipboardBytesField(fields []wireField, id uint32) ([]byte, error) {
	var found *wireField
	for i := range fields {
		if fields[i].id != id {
			continue
		}
		if fieldIsIntegerOrBytes(fields[i]) {
			if found != nil {
				return nil, errors.New("lyra: duplicate clipboard body")
			}
			found = &fields[i]
		}
	}
	if found == nil || found.wireType == 0 {
		return nil, errors.New("lyra: missing clipboard body")
	}
	return found.bytes, nil
}

func encodeClipboardEnvelope(kind uint64, field uint32, body []byte) []byte {
	out := appendIntegerField(nil, 1, kind)
	return appendBytesField(out, field, body)
}

func encodeClipboardFileInfoResponse(sequence uint32, entries []clipboardFileInfoEntry, status uint64) []byte {
	response := appendIntegerField(nil, 1, uint64(sequence))
	if status != 0 {
		response = appendIntegerField(response, 2, status)
	}
	for _, entry := range entries {
		info := appendBytesField(nil, 1, []byte(entry.name))
		info = appendIntegerField(info, 2, entry.size)
		row := appendIntegerField(nil, 1, entry.index)
		row = appendBytesField(row, 2, info)
		response = appendBytesField(response, 3, row)
	}
	return encodeClipboardEnvelope(3, 5, response)
}

func encodeClipboardFileContentAccept(sequence uint32, index uint64) []byte {
	body := appendIntegerField(nil, 1, uint64(sequence))
	body = appendIntegerField(body, 2, index)
	return encodeClipboardEnvelope(5, 7, body)
}

func encodeClipboardFileFailure(sequence uint32, item uint64, status uint64) []byte {
	body := appendIntegerField(nil, 1, uint64(sequence))
	body = appendIntegerField(body, 2, item)
	body = appendIntegerField(body, 3, status)
	return encodeClipboardEnvelope(5, 7, body)
}

// replyClipboardFileRequest parses one ClipboardEnvelope file request and
// builds the exact response envelope the native phone expects. Kind 1 returns
// file metadata rows; kind 4 returns the acceptance envelope (kind 5 with
// status omitted/0) and the item index that must be streamed next.
func replyClipboardFileRequest(request []byte, offer *clipboardOffer) (clipboardReply, error) {
	var out clipboardReply
	if len(request) > 16384 {
		return out, errors.New("lyra: oversized clipboard request")
	}
	root, err := parseFields(request)
	if err != nil {
		return out, errors.New("lyra: malformed clipboard request")
	}
	kind, err := clipboardNumber(root, 1)
	if err != nil {
		return out, err
	}
	if kind == 5 {
		bodyBytes, err := clipboardBytesField(root, 7)
		if err != nil {
			return out, err
		}
		status, _ := integerField(bodyBytes, 3)
		return out, fmt.Errorf("lyra: phone reported clipboard file failure (status %d)", status)
	}
	bodyField := uint32(0)
	switch kind {
	case 1:
		bodyField = 3
	case 4:
		bodyField = 6
	default:
		return out, errors.New("lyra: unsupported clipboard request")
	}
	if len(root) != 2 {
		return out, errors.New("lyra: ambiguous clipboard envelope")
	}
	bodyBytes, err := clipboardBytesField(root, bodyField)
	if err != nil {
		return out, err
	}
	body, err := parseFields(bodyBytes)
	if err != nil {
		return out, errors.New("lyra: malformed clipboard request body")
	}
	sequence, err := clipboardNumber(body, 1)
	if err != nil {
		return out, err
	}
	if sequence != uint64(offer.sequence) {
		return out, errors.New("lyra: expired clipboard offer")
	}
	out.kind = kind
	switch kind {
	case 1:
		if len(body) > 1 {
			return out, errors.New("lyra: invalid clipboard metadata request")
		}
		for _, field := range body {
			if field.id != 1 || field.wireType != 0 {
				return out, errors.New("lyra: invalid clipboard metadata request")
			}
		}
		entries := make([]clipboardFileInfoEntry, 0, len(offer.files))
		for index := range offer.files {
			source, err := offer.check(index)
			if err != nil {
				return out, err
			}
			entries = append(entries, clipboardFileInfoEntry{
				index: uint64(index),
				name:  source.name,
				size:  uint64(source.size),
			})
		}
		out.items = len(entries)
		out.message = encodeClipboardFileInfoResponse(uint32(sequence), entries, 0)
		return out, nil
	case 4:
		indexValue, err := clipboardNumber(body, 2)
		if err != nil {
			return out, err
		}
		if len(body) > 2 {
			return out, errors.New("lyra: invalid clipboard file request")
		}
		for _, field := range body {
			if (field.id != 1 && field.id != 2) || field.wireType != 0 {
				return out, errors.New("lyra: invalid clipboard file request")
			}
		}
		if indexValue > uint64(len(offer.files)-1) {
			return out, fmt.Errorf("%w: index %d", errClipboardUnknownItem, indexValue)
		}
		index := int(indexValue)
		source, err := offer.check(index)
		if err != nil {
			return out, err
		}
		out.file = &index
		out.fileSize = source.size
		out.message = encodeClipboardFileContentAccept(uint32(sequence), indexValue)
		return out, nil
	}
	return out, errors.New("lyra: unsupported clipboard request")
}
