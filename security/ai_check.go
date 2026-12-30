package security

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

var ErrAIGeneratedImage = errors.New("ai_generated_image_not_allowed")

// aiMetadataSignatures contains lowercase markers embedded by AI generators,
// C2PA/IPTC Content Credentials for algorithmic media, and diffusion UIs.
var aiMetadataSignatures = []string{
	"trainedalgorithmicmedia",
	"compositewithtrainedalgorithmicmedia",
	"algorithmicmedia",
	"comfyui",
	"automatic1111",
	"stable diffusion",
	"stablediffusion",
	"novelai",
	"invokeai",
	"midjourney",
	"dall-e",
	"dall·e",
	"adobe firefly",
	"google imagen",
	"synthid",
	"shedevrum",
	"шедеврум",
	"yandexart",
	"kandinsky",
	"fusionbrain",
	"civitai",
	"negative prompt:",
	"cfg scale:",
	"denoising strength:",
}

// CheckAIGeneratedImage inspects raw image bytes (before re-encoding) for
// AI generator metadata in EXIF/XMP/IPTC/C2PA segments and PNG text chunks
// (including zlib-compressed zTXt / iTXt chunks).
func CheckAIGeneratedImage(data []byte) error {
	if len(data) == 0 {
		return nil
	}

	if containsAISignature(data) {
		return ErrAIGeneratedImage
	}

	if isPNG(data) && checkPNGChunksForAI(data) {
		return ErrAIGeneratedImage
	}

	return nil
}

func containsAISignature(raw []byte) bool {
	// Cap raw metadata scan to first 512 KB + last 64 KB to stay fast on large files.
	var lower string
	if len(raw) <= 576*1024 {
		lower = strings.ToLower(string(raw))
	} else {
		head := strings.ToLower(string(raw[:512*1024]))
		tail := strings.ToLower(string(raw[len(raw)-64*1024:]))
		lower = head + "\n" + tail
	}

	for _, sig := range aiMetadataSignatures {
		if strings.Contains(lower, sig) {
			return true
		}
	}

	// Automatic1111 / SD PNG parameter prefix or steps+sampler combo
	if (strings.Contains(lower, "parameters\x00") || strings.Contains(lower, "steps: ")) &&
		(strings.Contains(lower, "sampler:") || strings.Contains(lower, "seed:") || strings.Contains(lower, "model:")) {
		return true
	}

	// ComfyUI JSON workflow embedded in text chunks
	if strings.Contains(lower, `"class_type"`) && strings.Contains(lower, `"inputs"`) {
		return true
	}

	return false
}

func isPNG(data []byte) bool {
	return len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
}

func checkPNGChunksForAI(data []byte) bool {
	offset := 8
	for offset+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		if length < 0 || offset+12+length > len(data) {
			break
		}
		chunkType := string(data[offset+4 : offset+8])
		chunkData := data[offset+8 : offset+8+length]

		switch chunkType {
		case "tEXt":
			if containsAISignature(chunkData) || isSDParameterChunk(chunkData) {
				return true
			}
		case "zTXt":
			if nul := bytes.IndexByte(chunkData, 0); nul >= 0 && nul+2 <= len(chunkData) {
				keyword := strings.ToLower(string(chunkData[:nul]))
				if keyword == "parameters" || keyword == "workflow" || keyword == "prompt" {
					return true
				}
				if inflated, ok := inflateZlibLimited(chunkData[nul+2:], 512*1024); ok {
					if containsAISignature(inflated) {
						return true
					}
				}
			}
		case "iTXt":
			if checkITXtChunk(chunkData) {
				return true
			}
		case "IEND":
			return false
		}

		offset += 12 + length
	}
	return false
}

func isSDParameterChunk(chunkData []byte) bool {
	nul := bytes.IndexByte(chunkData, 0)
	if nul < 0 {
		return false
	}
	keyword := strings.ToLower(string(chunkData[:nul]))
	return keyword == "parameters" || keyword == "workflow" || keyword == "prompt"
}

func checkITXtChunk(chunkData []byte) bool {
	nul := bytes.IndexByte(chunkData, 0)
	if nul < 0 || nul+3 > len(chunkData) {
		return false
	}
	keyword := strings.ToLower(string(chunkData[:nul]))
	if keyword == "parameters" || keyword == "workflow" || keyword == "prompt" {
		return true
	}

	compFlag := chunkData[nul+1]
	// Skip language tag and translated keyword (two NUL-terminated strings)
	rest := chunkData[nul+3:]
	for i := 0; i < 2; i++ {
		idx := bytes.IndexByte(rest, 0)
		if idx < 0 {
			return containsAISignature(chunkData)
		}
		rest = rest[idx+1:]
	}

	if compFlag == 1 {
		if inflated, ok := inflateZlibLimited(rest, 512*1024); ok {
			return containsAISignature(inflated)
		}
		return false
	}
	return containsAISignature(rest)
}

func inflateZlibLimited(compressed []byte, maxOut int64) ([]byte, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxOut))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}
