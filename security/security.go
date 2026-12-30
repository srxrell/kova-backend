package security

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"net"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._]{3,30}$`)
	hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

type RateLimiter struct {
	mu      sync.Mutex
	clients map[string]*clientWindow
	limit   int
	window  time.Duration
}

type clientWindow struct {
	count   int
	resetAt time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		clients: make(map[string]*clientWindow),
		limit:   limit,
		window:  window,
	}
	go rl.cleanupLoop()
	return rl
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		rl.mu.Lock()
		for ip, cw := range rl.clients {
			if now.After(cw.resetAt) {
				delete(rl.clients, ip)
			}
		}
		rl.mu.Unlock()
	}
}

func (rl *RateLimiter) Allow(ip string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	cw, exists := rl.clients[ip]
	if !exists || now.After(cw.resetAt) {
		rl.clients[ip] = &clientWindow{
			count:   1,
			resetAt: now.Add(rl.window),
		}
		return true
	}
	if cw.count >= rl.limit {
		return false
	}
	cw.count++
	return true
}

func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			ip := strings.TrimSpace(parts[0])
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if net.ParseIP(xri) != nil {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func Middleware(next http.Handler, authLimiter, apiLimiter *RateLimiter) http.Handler {
	allowedOrigins := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS"))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")

		if strings.HasPrefix(r.URL.Path, "/api/auth/") || strings.HasPrefix(r.URL.Path, "/api/me") {
			w.Header().Set("Cache-Control", "no-store")
		}

		origin := r.Header.Get("Origin")
		if allowedOrigins == "" || allowedOrigins == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if origin != "" {
			for _, allowed := range strings.Split(allowedOrigins, ",") {
				if strings.TrimSpace(allowed) == origin {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					break
				}
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		ip := ClientIP(r)
		if strings.HasPrefix(r.URL.Path, "/api/auth/") {
			if !authLimiter.Allow(ip) {
				http.Error(w, "too many requests, try again later", http.StatusTooManyRequests)
				return
			}
		} else if !apiLimiter.Allow(ip) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func ValidateUsername(u string) bool {
	return usernameRe.MatchString(u)
}

func ValidateEmail(raw string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if len(trimmed) < 3 || len(trimmed) > 254 {
		return "", false
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", false
	}
	return trimmed, true
}

func ValidatePassword(p string) bool {
	return len(p) >= 6 && len(p) <= 128
}

func ValidateHexColor(c string) bool {
	return hexColorRe.MatchString(c)
}

func ValidateUUID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

func ValidateImageUpload(data []byte, maxWidth, maxHeight int) (ext, contentType string, width, height int, err error) {
	if len(data) == 0 {
		return "", "", 0, 0, errors.New("empty image")
	}

	contentType = http.DetectContentType(data)
	switch contentType {
	case "image/png":
		ext = ".png"
	case "image/jpeg":
		ext = ".jpg"
	case "image/gif":
		ext = ".gif"
	case "image/webp":
		ext = ".webp"
	default:
		return "", "", 0, 0, errors.New("only valid png, jpg, gif, webp images allowed")
	}

	var imgWidth, imgHeight int
	if contentType == "image/webp" {
		w, h, werr := decodeWebPConfig(data)
		if werr != nil {
			return "", "", 0, 0, errors.New("corrupted or invalid image")
		}
		imgWidth, imgHeight = w, h
	} else {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return "", "", 0, 0, errors.New("corrupted or invalid image")
		}
		imgWidth, imgHeight = cfg.Width, cfg.Height
	}
	if imgWidth <= 0 || imgHeight <= 0 || imgWidth > maxWidth || imgHeight > maxHeight {
		return "", "", 0, 0, errors.New("image dimensions out of allowed bounds")
	}

	if err := CheckAIGeneratedImage(data); err != nil {
		return "", "", 0, 0, err
	}

	return ext, contentType, imgWidth, imgHeight, nil
}

func decodeWebPConfig(data []byte) (int, int, error) {
	if len(data) < 30 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, errors.New("invalid webp header")
	}
	chunk := string(data[12:16])
	switch chunk {
	case "VP8X":
		w := (int(data[24]) | int(data[25])<<8 | int(data[26])<<16) + 1
		h := (int(data[27]) | int(data[28])<<8 | int(data[29])<<16) + 1
		return w, h, nil
	case "VP8L":
		if data[20] != 0x2f {
			return 0, 0, errors.New("invalid vp8l signature")
		}
		v := binary.LittleEndian.Uint32(data[21:25])
		w := int(v&0x3fff) + 1
		h := int((v>>14)&0x3fff) + 1
		return w, h, nil
	case "VP8 ":
		if data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
			return 0, 0, errors.New("invalid vp8 keyframe")
		}
		w := int(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff)
		h := int(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff)
		return w, h, nil
	default:
		return 0, 0, errors.New("unsupported webp chunk")
	}
}
