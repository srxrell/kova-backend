package security

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func buildCleanPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	img.Set(0, 0, color.RGBA{R: 120, G: 80, B: 240, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func injectPNGChunk(pngBytes []byte, chunkType string, data []byte) []byte {
	// Insert right before IEND (last 12 bytes)
	iendPos := len(pngBytes) - 12
	var out bytes.Buffer
	out.Write(pngBytes[:iendPos])

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	out.Write(lenBuf[:])
	out.WriteString(chunkType)
	out.Write(data)
	out.Write([]byte{0, 0, 0, 0}) // dummy CRC (not needed for chunk scanner)
	out.Write(pngBytes[iendPos:])
	return out.Bytes()
}

func TestCheckAIGeneratedImage_CleanPNG(t *testing.T) {
	clean := buildCleanPNG(t)
	if err := CheckAIGeneratedImage(clean); err != nil {
		t.Fatalf("expected clean PNG to pass, got %v", err)
	}
}

func TestCheckAIGeneratedImage_DetectsSDParametersTextChunk(t *testing.T) {
	clean := buildCleanPNG(t)
	chunk := append([]byte("parameters\x00"), []byte("1girl, masterpiece\nSteps: 20, CFG scale: 7")...)
	aiPng := injectPNGChunk(clean, "tEXt", chunk)

	if err := CheckAIGeneratedImage(aiPng); err != ErrAIGeneratedImage {
		t.Fatalf("expected ErrAIGeneratedImage, got %v", err)
	}
}

func TestCheckAIGeneratedImage_DetectsCompressedZTXt(t *testing.T) {
	clean := buildCleanPNG(t)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(`{"1": {"class_type": "KSampler", "inputs": {}}}`))
	_ = zw.Close()

	var chunk bytes.Buffer
	chunk.WriteString("Description")
	chunk.WriteByte(0)
	chunk.WriteByte(0)
	chunk.Write(zbuf.Bytes())

	aiPng := injectPNGChunk(clean, "zTXt", chunk.Bytes())
	if err := CheckAIGeneratedImage(aiPng); err != ErrAIGeneratedImage {
		t.Fatalf("expected ErrAIGeneratedImage for compressed zTXt, got %v", err)
	}
}

func TestCheckAIGeneratedImage_DetectsXMPTrainedAlgorithmicMedia(t *testing.T) {
	clean := buildCleanPNG(t)
	xmp := []byte(`<x:xmpmeta><rdf:Description iptcExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/></x:xmpmeta>`)
	aiPng := injectPNGChunk(clean, "iTXt", append([]byte("XML:com.adobe.xmp\x00\x00\x00\x00\x00"), xmp...))

	if err := CheckAIGeneratedImage(aiPng); err != ErrAIGeneratedImage {
		t.Fatalf("expected ErrAIGeneratedImage for XMP tag, got %v", err)
	}
}
