package security

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidators(t *testing.T) {
	if !ValidateUsername("serell_vorne.1") {
		t.Fatal("expected valid username")
	}
	if ValidateUsername("ab") || ValidateUsername("bad user!") {
		t.Fatal("expected invalid usernames to be rejected")
	}

	if email, ok := ValidateEmail("  User@Example.COM "); !ok || email != "user@example.com" {
		t.Fatalf("expected normalized email, got %q (%v)", email, ok)
	}
	if _, ok := ValidateEmail("not-an-email"); ok {
		t.Fatal("expected invalid email to be rejected")
	}

	if !ValidateHexColor("#7B61FF") {
		t.Fatal("expected valid hex color")
	}
	if ValidateHexColor("#7B61FF;evil") || ValidateHexColor("7B61FF") {
		t.Fatal("expected invalid hex color to be rejected")
	}

	if !ValidateUUID("550e8400-e29b-41d4-a716-446655440000") {
		t.Fatal("expected valid uuid")
	}
	if ValidateUUID("not-a-uuid") {
		t.Fatal("expected invalid uuid to be rejected")
	}
}

func TestValidateImageUpload(t *testing.T) {
	// Reject spoofed PNG (HTML payload)
	if _, _, _, _, err := ValidateImageUpload([]byte("<html><script>alert(1)</script></html>"), 1000, 1000); err == nil {
		t.Fatal("expected spoofed non-image bytes to be rejected")
	}

	// Accept real PNG
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}

	ext, ct, w, h, err := ValidateImageUpload(buf.Bytes(), 1000, 1000)
	if err != nil {
		t.Fatalf("expected valid png to pass, got %v", err)
	}
	if ext != ".png" || ct != "image/png" || w != 4 || h != 4 {
		t.Fatalf("unexpected image metadata: ext=%s ct=%s w=%d h=%d", ext, ct, w, h)
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, time.Minute)
	if !rl.Allow("1.2.3.4") || !rl.Allow("1.2.3.4") {
		t.Fatal("expected first two requests to pass")
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("expected third request to be rate-limited")
	}
	if !rl.Allow("5.6.7.8") {
		t.Fatal("expected different IP to pass")
	}
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	authRL := NewRateLimiter(10, time.Minute)
	apiRL := NewRateLimiter(10, time.Minute)
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), authRL, apiRL)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options header")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store header on auth route")
	}
}
