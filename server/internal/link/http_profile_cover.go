package link

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
)

// The cover encodings of a traffic profile: the frames travel inside a
// body that is shaped like something else entirely -- a PNG picture, a
// JavaScript bundle, a stylesheet -- instead of wearing the base64 or hex
// they are made of.
//
// The payload is hex text in every case (hex is the alphabet a JS string
// or a CSS custom property holds most naturally), carried at a fixed
// place the other side knows:
//
//   - png: the `Comment` tEXt chunk of a valid 1x1 PNG (signature, IHDR,
//     tEXt, IEND, every chunk CRC correct), so the body parses as a
//     picture to anything that only looks at its shape;
//   - js:  a string constant, `const _d = "<hex>";`;
//   - css: a custom property, `.a{--d:"<hex>"}`.
//
// The Rust implant wraps and unwraps the same three shapes
// (`profile_http.rs`); the built-in profile test keeps the two parsers
// honest about each other's strings.

var pngSignature = []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}

// encodeCover writes frames the way a cover profile writes them.
func encodeCover(body []byte, encoding string) []byte {
	text := hex.EncodeToString(body)
	switch encoding {
	case "png":
		return pngWrap(text)
	case "js":
		return []byte("const _d = \"" + text + "\";\n")
	case "css":
		return []byte(".a{--d:\"" + text + "\"}\n")
	default:
		return body
	}
}

// decodeCover is the reading half of encodeCover.  Cover bodies are never
// trimmed first (see DecodeBody): the markers and the PNG chunks say
// exactly where the payload is.
func decodeCover(body []byte, encoding string) ([]byte, error) {
	switch encoding {
	case "png":
		return pngUnwrap(body)
	case "js":
		return coverUnwrap(body, []byte("const _d = \""), []byte("\";"))
	case "css":
		return coverUnwrap(body, []byte("--d:\""), []byte("\"}"))
	default:
		return nil, fmt.Errorf("cover body: %q is not a cover encoding", encoding)
	}
}

// pngChunk renders one PNG chunk: length, kind, data, and the CRC over
// kind+data that PNG requires.
func pngChunk(kind string, data []byte) []byte {
	out := make([]byte, 0, len(data)+12)
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], uint32(len(data)))
	out = append(out, word[:]...)
	out = append(out, kind...)
	out = append(out, data...)
	over := make([]byte, 0, 4+len(data))
	over = append(over, kind...)
	over = append(over, data...)
	binary.BigEndian.PutUint32(word[:], crc32.ChecksumIEEE(over))
	out = append(out, word[:]...)
	return out
}

// pngWrap wraps hex text in a valid 1x1 PNG.
func pngWrap(hexText string) []byte {
	var out bytes.Buffer
	out.Write(pngSignature)
	ihdr := make([]byte, 0, 13)
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], 1)
	ihdr = append(ihdr, word[:]...)
	ihdr = append(ihdr, word[:]...)
	ihdr = append(ihdr, 8, 2, 0, 0, 0)
	out.Write(pngChunk("IHDR", ihdr))
	text := append([]byte("Comment\x00"), hexText...)
	out.Write(pngChunk("tEXt", text))
	out.Write(pngChunk("IEND", nil))
	return out.Bytes()
}

// pngUnwrap reads the Comment tEXt chunk back out of a PNG cover body,
// checking the signature and every chunk CRC on the way.
func pngUnwrap(body []byte) ([]byte, error) {
	if len(body) < len(pngSignature) || !bytes.Equal(body[:len(pngSignature)], pngSignature) {
		return nil, fmt.Errorf("png cover: missing PNG signature")
	}
	offset := len(pngSignature)
	for offset+8 <= len(body) {
		size := int(binary.BigEndian.Uint32(body[offset : offset+4]))
		kind := string(body[offset+4 : offset+8])
		start := offset + 8
		end := start + size
		if size < 0 || end < start || end+4 > len(body) {
			return nil, fmt.Errorf("png cover: truncated chunk")
		}
		stored := binary.BigEndian.Uint32(body[end : end+4])
		over := make([]byte, 0, 4+size)
		over = append(over, body[offset+4:offset+8]...)
		over = append(over, body[start:end]...)
		if crc32.ChecksumIEEE(over) != stored {
			return nil, fmt.Errorf("png cover: chunk CRC mismatch")
		}
		if kind == "tEXt" {
			data := body[start:end]
			nul := bytes.IndexByte(data, 0)
			if nul < 0 {
				return nil, fmt.Errorf("png cover: tEXt without a keyword")
			}
			if string(data[:nul]) != "Comment" {
				return nil, fmt.Errorf("png cover: tEXt keyword is not Comment")
			}
			return hexDecodeFiltered(data[nul+1:])
		}
		if kind == "IEND" {
			break
		}
		offset = end + 4
	}
	return nil, fmt.Errorf("png cover: no Comment chunk")
}

// coverUnwrap reads the hex between two fixed markers (the JS and CSS
// shapes).
func coverUnwrap(body, prefix, suffix []byte) ([]byte, error) {
	at := bytes.Index(body, prefix)
	if at < 0 {
		return nil, fmt.Errorf("cover body: opening marker not found")
	}
	rest := body[at+len(prefix):]
	end := bytes.Index(rest, suffix)
	if end < 0 {
		return nil, fmt.Errorf("cover body: closing marker not found")
	}
	return hexDecodeFiltered(rest[:end])
}

// hexDecodeFiltered decodes hex text, ignoring ASCII whitespace the way
// the implant's decoder does.
func hexDecodeFiltered(text []byte) ([]byte, error) {
	filtered := make([]byte, 0, len(text))
	for _, b := range text {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			filtered = append(filtered, b)
		}
	}
	out := make([]byte, len(filtered)/2)
	if _, err := hex.Decode(out, filtered); err != nil {
		return nil, fmt.Errorf("cover body: %w", err)
	}
	return out, nil
}
