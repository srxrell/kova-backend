package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"backend/auth"
	"backend/db"
	"backend/models/artwork"
	"backend/security"
	"backend/storage"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
)

const (
	maxJSONBodyBytes     int64 = 64 << 10
	maxAvatarBytes       int64 = 10 << 20
	maxArtworkBytes      int64 = 15 << 20
	maxImageDimension          = 16384
	maxProfileNameRunes        = 50
	maxBioRunes                = 240
	maxArtworkTitleRunes       = 120
	maxArtworkDescRunes        = 1000
	maxCommentRunes            = 500
)

func loadJWTSecret() []byte {
	jwtSecret := os.Getenv("JWT_SECRET")
	isProd := os.Getenv("RENDER") != "" || strings.EqualFold(os.Getenv("APP_ENV"), "production")

	if len(jwtSecret) < 32 {
		if isProd {
			log.Fatal("SECURITY ERROR: JWT_SECRET must be set and at least 32 characters in production")
		}
		if jwtSecret == "" {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				log.Fatalf("failed to generate ephemeral jwt secret: %v", err)
			}
			log.Println("WARNING: JWT_SECRET not set; using ephemeral random key for this dev session")
			return buf
		}
		log.Println("WARNING: JWT_SECRET is shorter than 32 characters; use a stronger secret in production")
	}
	return []byte(jwtSecret)
}

func truncateRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > max {
		return string(r[:max])
	}
	return string(r)
}

func parseTags(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var parts []string
	if strings.HasPrefix(raw, "[") {
		_ = json.Unmarshal([]byte(raw), &parts)
	} else {
		parts = strings.Split(raw, ",")
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		tag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(p, "#")))
		if tag == "" || len([]rune(tag)) > 30 {
			continue
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
		if len(out) >= 15 {
			break
		}
	}
	return out
}

func storageKeyFromURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	base := path.Base(u.Path)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return base
}

func sendResetEmail(toEmail, code string) error {
	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	user := strings.TrimSpace(os.Getenv("SMTP_USER"))
	pass := strings.TrimSpace(os.Getenv("SMTP_PASS"))
	from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	if host == "" {
		return fmt.Errorf("smtp not configured")
	}
	if port == "" {
		port = "587"
	}
	if from == "" {
		from = user
	}
	msg := []byte(fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: KOVA Password Reset\r\n\r\nYour KOVA reset code: %s (valid for 15 minutes).\r\n",
		from, toEmail, code,
	))
	var authSMTP smtp.Auth
	if user != "" {
		authSMTP = smtp.PlainAuth("", user, pass, host)
	}
	return smtp.SendMail(host+":"+port, authSMTP, from, []string{toEmail}, msg)
}

func fetchUserProfile(ctx context.Context, pool *pgxpool.Pool, targetID, viewerID string) (artwork.UserProfile, error) {
	var resp artwork.UserProfile
	err := pool.QueryRow(ctx, `
		SELECT u.id, u.username,
		       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
		       COALESCE(u.bio, ''), COALESCE(u.avatar, ''), u.is_private,
		       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#8372F8'),
		       COALESCE(u.avatar_position, 'right'),
		       COALESCE(u.notify_likes, true), COALESCE(u.notify_follows, true),
		       COALESCE(u.notify_comments, true), COALESCE(u.hide_nsfw, true),
		       COALESCE(u.allow_comments_default, true), COALESCE(u.show_in_search, true),
		       COALESCE(u.allow_mentions, true), COALESCE(u.theme_mode, 'light'),
		       COALESCE(u.language, 'en'),
		       u.is_ai_slop_marked,
		       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
		       (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id),
		       (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id),
		       CASE WHEN $2 = '' THEN false ELSE EXISTS(
		           SELECT 1 FROM follows f WHERE f.follower_id::text = $2 AND f.following_id = u.id
		       ) END
		FROM users u
		WHERE u.id = $1
	`, targetID, viewerID).Scan(
		&resp.ID, &resp.Username, &resp.FirstName, &resp.LastName,
		&resp.Bio, &resp.Avatar, &resp.IsPrivate,
		&resp.BannerType, &resp.BannerBackground, &resp.AvatarPosition,
		&resp.NotifyLikes, &resp.NotifyFollows,
		&resp.NotifyComments, &resp.HideNSFW,
		&resp.AllowCommentsDefault, &resp.ShowInSearch,
		&resp.AllowMentions, &resp.ThemeMode, &resp.Language,
		&resp.IsAISlopMarked,
		&resp.ArtworksCount, &resp.FollowersCount, &resp.FollowingCount,
		&resp.IsFollowing,
	)
	return resp, err
}

func createNotification(ctx context.Context, pool *pgxpool.Pool, userID, actorID, notifType, artworkID, text string) {
	if userID == "" || actorID == "" || userID == actorID {
		return
	}
	var notifyLikes, notifyFollows, notifyComments bool
	if err := pool.QueryRow(ctx, `
		SELECT COALESCE(notify_likes, true), COALESCE(notify_follows, true), COALESCE(notify_comments, true)
		FROM users WHERE id = $1
	`, userID).Scan(&notifyLikes, &notifyFollows, &notifyComments); err != nil {
		return
	}
	if notifType == "like" && !notifyLikes {
		return
	}
	if notifType == "follow" && !notifyFollows {
		return
	}
	if notifType == "comment" && !notifyComments {
		return
	}
	if artworkID == "" {
		_, _ = pool.Exec(ctx, `
			INSERT INTO notifications (user_id, actor_id, type, text)
			VALUES ($1, $2, $3, $4)
		`, userID, actorID, notifType, text)
		return
	}
	_, _ = pool.Exec(ctx, `
		INSERT INTO notifications (user_id, actor_id, type, artwork_id, text)
		VALUES ($1, $2, $3, $4, $5)
	`, userID, actorID, notifType, artworkID, text)
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("INFO: .env not loaded (using system env)")
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" && os.Getenv("host") != "" {
		dbPort := os.Getenv("db_port")
		if dbPort == "" {
			dbPort = os.Getenv("port")
		}
		if dbPort == "" {
			dbPort = "6543"
		}
		dsn = fmt.Sprintf(
			"postgres://%s:%s@%s:%s/%s?sslmode=require&default_query_exec_mode=simple_protocol",
			url.QueryEscape(os.Getenv("user")),
			url.QueryEscape(os.Getenv("password")),
			os.Getenv("host"),
			dbPort,
			os.Getenv("database"),
		)
	}
	if dsn == "" {
		dsn = "postgres://postgres:postgres@localhost:5432/kovadb?sslmode=disable"
	}

	secret := loadJWTSecret()

	port := os.Getenv("PORT")
	if port == "" || port == "6543" {
		port = "8080"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		log.Fatalf("db connection failed: %v", err)
	}
	defer pool.Close()

	if err := db.EnsureSchema(ctx, pool); err != nil {
		log.Fatalf("schema setup failed: %v", err)
	}

	mux := http.NewServeMux()

	var store storage.Storage
	if os.Getenv("SUPABASE_URL") != "" {
		bucket := os.Getenv("SUPABASE_BUCKET")
		if bucket == "" {
			bucket = "artworks"
		}
		serviceKey := os.Getenv("SUPABASE_SERVICE_KEY")
		if serviceKey == "" {
			serviceKey = os.Getenv("SUPABASE_SECRET_KEY")
		}
		store = storage.NewSupabaseStorage(
			os.Getenv("SUPABASE_URL"),
			serviceKey,
			bucket,
		)
		log.Println("Using Supabase Storage")
	} else {
		localStore, err := storage.NewLocalStorage("./uploads")
		if err != nil {
			log.Fatalf("local storage init failed: %v", err)
		}
		store = localStore
		mux.Handle("GET /uploads/", http.StripPrefix("/uploads/", http.FileServer(http.Dir("./uploads"))))
		log.Println("Using local ./uploads storage")
	}

	getUserID := func(r *http.Request) (string, error) {
		header := r.Header.Get("Authorization")
		if len(header) < 8 || !strings.EqualFold(header[:7], "Bearer ") {
			return "", fmt.Errorf("missing token")
		}
		return auth.ParseToken(strings.TrimSpace(header[7:]), secret)
	}

	optionalUserID := func(r *http.Request) string {
		id, err := getUserID(r)
		if err != nil {
			return ""
		}
		return id
	}

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			http.Error(w, "db down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	registerGroupRoutes(mux, pool, store, getUserID, optionalUserID)

	mux.HandleFunc("POST /api/auth/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		req.Username = strings.TrimSpace(req.Username)
		if !security.ValidateUsername(req.Username) {
			http.Error(w, "username must be 3-30 chars (letters, digits, . or _)", http.StatusBadRequest)
			return
		}
		normalizedEmail, ok := security.ValidateEmail(req.Email)
		if !ok {
			http.Error(w, "invalid email address", http.StatusBadRequest)
			return
		}
		if !security.ValidatePassword(req.Password) {
			http.Error(w, "password must be 6-128 characters", http.StatusBadRequest)
			return
		}

		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		var userID string
		err = pool.QueryRow(r.Context(), `
			INSERT INTO users (username, email, password_hash)
			VALUES ($1, $2, $3)
			RETURNING id
		`, req.Username, normalizedEmail, hash).Scan(&userID)
		if err != nil {
			http.Error(w, "username or email already in use", http.StatusConflict)
			return
		}

		token, err := auth.GenerateToken(userID, secret)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{
			"id":    userID,
			"token": token,
		})
	})

	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		normalizedEmail, ok := security.ValidateEmail(req.Email)
		if !ok || !security.ValidatePassword(req.Password) {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		var userID, hash string
		err := pool.QueryRow(r.Context(), `
			SELECT id, password_hash FROM users WHERE LOWER(email) = $1
		`, normalizedEmail).Scan(&userID, &hash)
		if err != nil || !auth.VerifyPassword(req.Password, hash) {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		token, err := auth.GenerateToken(userID, secret)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"id":    userID,
			"token": token,
		})
	})

	mux.HandleFunc("POST /api/auth/forgot-password", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email string `json:"email"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		normalizedEmail, ok := security.ValidateEmail(req.Email)
		if !ok {
			http.Error(w, "invalid email address", http.StatusBadRequest)
			return
		}

		var userID string
		if err := pool.QueryRow(r.Context(), `SELECT id FROM users WHERE LOWER(email) = $1`, normalizedEmail).Scan(&userID); err != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"status": "sent"})
			return
		}

		num, err := rand.Int(rand.Reader, big.NewInt(900000))
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		code := fmt.Sprintf("%06d", num.Int64()+100000)
		codeHash, err := auth.HashPassword(code)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		_, _ = pool.Exec(r.Context(), `DELETE FROM password_resets WHERE user_id = $1`, userID)
		if _, err := pool.Exec(r.Context(), `
			INSERT INTO password_resets (user_id, code_hash, expires_at)
			VALUES ($1, $2, $3)
		`, userID, codeHash, time.Now().Add(15*time.Minute)); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if err := sendResetEmail(normalizedEmail, code); err != nil {
			http.Error(w, "SMTP not configured on server; cannot send reset code", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "sent"})
	})

	mux.HandleFunc("POST /api/auth/reset-password", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email       string `json:"email"`
			Code        string `json:"code"`
			NewPassword string `json:"new_password"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		normalizedEmail, ok := security.ValidateEmail(req.Email)
		if !ok || !security.ValidatePassword(req.NewPassword) || len(strings.TrimSpace(req.Code)) != 6 {
			http.Error(w, "invalid reset parameters", http.StatusBadRequest)
			return
		}

		var userID, codeHash string
		var expiresAt time.Time
		err := pool.QueryRow(r.Context(), `
			SELECT u.id, pr.code_hash, pr.expires_at
			FROM users u
			JOIN password_resets pr ON pr.user_id = u.id
			WHERE LOWER(u.email) = $1
			ORDER BY pr.created_at DESC
			LIMIT 1
		`, normalizedEmail).Scan(&userID, &codeHash, &expiresAt)
		if err != nil || time.Now().After(expiresAt) || !auth.VerifyPassword(strings.TrimSpace(req.Code), codeHash) {
			http.Error(w, "invalid or expired reset code", http.StatusBadRequest)
			return
		}

		newHash, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if _, err := pool.Exec(r.Context(), `UPDATE users SET password_hash = $1 WHERE id = $2`, newHash, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		_, _ = pool.Exec(r.Context(), `DELETE FROM password_resets WHERE user_id = $1`, userID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "reset"})
	})

	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		resp, err := fetchUserProfile(r.Context(), pool, userID, "")
		if err != nil {
			log.Printf("get me (%s): %v", userID, err)
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("PATCH /api/me", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var req struct {
			Username             *string `json:"username"`
			FirstName            *string `json:"firstname"`
			LastName             *string `json:"lastname"`
			Bio                  *string `json:"bio"`
			IsPrivate            *bool   `json:"isprivate"`
			AvatarPosition       *string `json:"avatar_position"`
			NotifyLikes          *bool   `json:"notify_likes"`
			NotifyFollows        *bool   `json:"notify_follows"`
			NotifyComments       *bool   `json:"notify_comments"`
			HideNSFW             *bool   `json:"hide_nsfw"`
			AllowCommentsDefault *bool   `json:"allow_comments_default"`
			ShowInSearch         *bool   `json:"show_in_search"`
			AllowMentions        *bool   `json:"allow_mentions"`
			ThemeMode            *string `json:"theme_mode"`
			Language             *string `json:"language"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		if req.Username != nil {
			uname := strings.TrimSpace(*req.Username)
			if !security.ValidateUsername(uname) {
				http.Error(w, "username must be 3-30 chars (letters, digits, . or _)", http.StatusBadRequest)
				return
			}
			if _, err := pool.Exec(r.Context(), `UPDATE users SET username = $1 WHERE id = $2`, uname, userID); err != nil {
				http.Error(w, "username already taken", http.StatusConflict)
				return
			}
		}
		if req.FirstName != nil {
			fn := truncateRunes(*req.FirstName, maxProfileNameRunes)
			if _, err := pool.Exec(r.Context(), `UPDATE users SET first_name = $1 WHERE id = $2`, fn, userID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		if req.LastName != nil {
			ln := truncateRunes(*req.LastName, maxProfileNameRunes)
			if _, err := pool.Exec(r.Context(), `UPDATE users SET last_name = $1 WHERE id = $2`, ln, userID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		if req.Bio != nil {
			bio := truncateRunes(*req.Bio, maxBioRunes)
			if _, err := pool.Exec(r.Context(), `UPDATE users SET bio = $1 WHERE id = $2`, bio, userID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		if req.IsPrivate != nil {
			if _, err := pool.Exec(r.Context(), `UPDATE users SET is_private = $1 WHERE id = $2`, *req.IsPrivate, userID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		if req.AvatarPosition != nil {
			pos := strings.ToLower(strings.TrimSpace(*req.AvatarPosition))
			if pos != "left" && pos != "top" && pos != "right" {
				http.Error(w, "invalid avatar_position", http.StatusBadRequest)
				return
			}
			if _, err := pool.Exec(r.Context(), `UPDATE users SET avatar_position = $1 WHERE id = $2`, pos, userID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		if req.NotifyLikes != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET notify_likes = $1 WHERE id = $2`, *req.NotifyLikes, userID)
		}
		if req.NotifyFollows != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET notify_follows = $1 WHERE id = $2`, *req.NotifyFollows, userID)
		}
		if req.NotifyComments != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET notify_comments = $1 WHERE id = $2`, *req.NotifyComments, userID)
		}
		if req.HideNSFW != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET hide_nsfw = $1 WHERE id = $2`, *req.HideNSFW, userID)
		}
		if req.AllowCommentsDefault != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET allow_comments_default = $1 WHERE id = $2`, *req.AllowCommentsDefault, userID)
		}
		if req.ShowInSearch != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET show_in_search = $1 WHERE id = $2`, *req.ShowInSearch, userID)
		}
		if req.AllowMentions != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET allow_mentions = $1 WHERE id = $2`, *req.AllowMentions, userID)
		}
		if req.ThemeMode != nil {
			tm := strings.ToLower(strings.TrimSpace(*req.ThemeMode))
			if tm != "light" && tm != "dark" && tm != "system" {
				http.Error(w, "invalid theme_mode", http.StatusBadRequest)
				return
			}
			_, _ = pool.Exec(r.Context(), `UPDATE users SET theme_mode = $1 WHERE id = $2`, tm, userID)
		}
		if req.Language != nil {
			lang := strings.ToLower(strings.TrimSpace(*req.Language))
			if lang != "ru" && lang != "en" {
				http.Error(w, "invalid language", http.StatusBadRequest)
				return
			}
			_, _ = pool.Exec(r.Context(), `UPDATE users SET language = $1 WHERE id = $2`, lang, userID)
		}

		resp, err := fetchUserProfile(r.Context(), pool, userID, "")
		if err != nil {
			log.Printf("get me (%s): %v", userID, err)
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("DELETE /api/me", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		tag, err := pool.Exec(r.Context(), `DELETE FROM users WHERE id = $1`, userID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if tag.RowsAffected() == 0 {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("PATCH /api/me/email", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		normalizedEmail, ok := security.ValidateEmail(req.Email)
		if !ok {
			http.Error(w, "invalid email address", http.StatusBadRequest)
			return
		}

		var hash string
		if err := pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&hash); err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		if !auth.VerifyPassword(req.Password, hash) {
			http.Error(w, "invalid password", http.StatusUnauthorized)
			return
		}

		if _, err := pool.Exec(r.Context(), `UPDATE users SET email = $1 WHERE id = $2`, normalizedEmail, userID); err != nil {
			http.Error(w, "email already in use", http.StatusConflict)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"email": normalizedEmail})
	})

	mux.HandleFunc("PATCH /api/me/password", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var req struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if !security.ValidatePassword(req.NewPassword) {
			http.Error(w, "new password must be 6-128 characters", http.StatusBadRequest)
			return
		}

		var hash string
		if err := pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&hash); err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		if !auth.VerifyPassword(req.CurrentPassword, hash) {
			http.Error(w, "invalid current password", http.StatusUnauthorized)
			return
		}

		newHash, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if _, err := pool.Exec(r.Context(), `UPDATE users SET password_hash = $1 WHERE id = $2`, newHash, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
	})

	mux.HandleFunc("PATCH /api/me/avatar", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
		if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
			http.Error(w, "file too large or invalid form", http.StatusBadRequest)
			return
		}

		file, _, err := r.FormFile("image")
		if err != nil {
			http.Error(w, "image file is required", http.StatusBadRequest)
			return
		}
		defer file.Close()

		data, err := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
		if err != nil {
			http.Error(w, "failed to read file", http.StatusInternalServerError)
			return
		}
		if int64(len(data)) > maxAvatarBytes {
			http.Error(w, "file too large (max 10 MB)", http.StatusBadRequest)
			return
		}

		ext, contentType, _, _, err := security.ValidateImageUpload(data, maxImageDimension, maxImageDimension)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		var oldAvatar string
		var isSlopMarked bool
		err = pool.QueryRow(r.Context(), `SELECT COALESCE(avatar, ''), is_ai_slop_marked FROM users WHERE id = $1`, userID).Scan(&oldAvatar, &isSlopMarked)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if isSlopMarked {
			http.Error(w, "account is marked as AI SLOP", http.StatusForbidden)
			return
		}

		_, avatarURL, err := store.Save(r.Context(), bytes.NewReader(data), ext, contentType)
		if err != nil {
			log.Printf("save avatar: %v", err)
			http.Error(w, "failed to save avatar", http.StatusInternalServerError)
			return
		}

		_, err = pool.Exec(r.Context(), `
			UPDATE users SET avatar = $1 WHERE id = $2
		`, avatarURL, userID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if oldKey := storageKeyFromURL(oldAvatar); oldKey != "" {
			_ = store.Delete(r.Context(), oldKey)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"avatar": avatarURL,
		})
	})

	mux.HandleFunc("DELETE /api/me/avatar", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var oldAvatar string
		var isSlopMarked bool
		err = pool.QueryRow(r.Context(), `SELECT COALESCE(avatar, ''), is_ai_slop_marked FROM users WHERE id = $1`, userID).Scan(&oldAvatar, &isSlopMarked)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if isSlopMarked {
			http.Error(w, "account is marked as AI SLOP", http.StatusForbidden)
			return
		}
		if _, err := pool.Exec(r.Context(), `UPDATE users SET avatar = '' WHERE id = $1`, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if oldKey := storageKeyFromURL(oldAvatar); oldKey != "" {
			_ = store.Delete(r.Context(), oldKey)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("PATCH /api/me/banner", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "multipart/form-data") {
			r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
			if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
				http.Error(w, "file too large or invalid form", http.StatusBadRequest)
				return
			}
			file, _, err := r.FormFile("image")
			if err != nil {
				http.Error(w, "image file is required", http.StatusBadRequest)
				return
			}
			defer file.Close()

			data, err := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
			if err != nil {
				http.Error(w, "failed to read file", http.StatusInternalServerError)
				return
			}
			if int64(len(data)) > maxAvatarBytes {
				http.Error(w, "file too large (max 10 MB)", http.StatusBadRequest)
				return
			}

			ext, contentType, _, _, err := security.ValidateImageUpload(data, maxImageDimension, maxImageDimension)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			var oldBannerType, oldBannerBg string
			var isSlopMarked bool
			err = pool.QueryRow(r.Context(), `SELECT COALESCE(banner_type, ''), COALESCE(banner_bg, ''), is_ai_slop_marked FROM users WHERE id = $1`, userID).Scan(&oldBannerType, &oldBannerBg, &isSlopMarked)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if isSlopMarked {
				http.Error(w, "account is marked as AI SLOP", http.StatusForbidden)
				return
			}

			_, imageURL, err := store.Save(r.Context(), bytes.NewReader(data), ext, contentType)
			if err != nil {
				log.Printf("save banner: %v", err)
				http.Error(w, "failed to save banner", http.StatusInternalServerError)
				return
			}

			_, err = pool.Exec(r.Context(), `
				UPDATE users SET banner_type = 'image', banner_bg = $1 WHERE id = $2
			`, imageURL, userID)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if oldBannerType == "image" {
				if oldKey := storageKeyFromURL(oldBannerBg); oldKey != "" {
					_ = store.Delete(r.Context(), oldKey)
				}
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{
				"banner_type": "image",
				"bannerbg":    imageURL,
			})
			return
		}

		var req struct {
			Color string `json:"color"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil || !security.ValidateHexColor(req.Color) {
			http.Error(w, "invalid hex color (expected #RRGGBB)", http.StatusBadRequest)
			return
		}

		_, err = pool.Exec(r.Context(), `
			UPDATE users SET banner_type = 'color', banner_bg = $1 WHERE id = $2
		`, req.Color, userID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"banner_type": "color",
			"bannerbg":    req.Color,
		})
	})

	mux.HandleFunc("GET /api/users/search", func(w http.ResponseWriter, r *http.Request) {
		q := truncateRunes(r.URL.Query().Get("q"), 60)
		viewerID := optionalUserID(r)
		pattern := "%" + q + "%"

		rows, err := pool.Query(r.Context(), `
			SELECT u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
			       COALESCE(u.bio, ''), COALESCE(u.avatar, ''), u.is_private,
			       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#8372F8'),
			       COALESCE(u.avatar_position, 'right'),
			       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(
			           SELECT 1 FROM follows f WHERE f.follower_id::text = $2 AND f.following_id = u.id
			       ) END
			FROM users u
			WHERE COALESCE(u.show_in_search, true) = true AND ($1 = '%%' OR u.username ILIKE $1 OR u.first_name ILIKE $1 OR u.last_name ILIKE $1)
			ORDER BY u.created_at DESC
			LIMIT 30
		`, pattern, viewerID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.UserProfile, 0)
		for rows.Next() {
			var u artwork.UserProfile
			if err := rows.Scan(
				&u.ID, &u.Username, &u.FirstName, &u.LastName,
				&u.Bio, &u.Avatar, &u.IsPrivate,
				&u.BannerType, &u.BannerBackground, &u.AvatarPosition,
				&u.ArtworksCount, &u.FollowersCount, &u.FollowingCount,
				&u.IsFollowing,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, u)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		targetID := r.PathValue("id")
		if !security.ValidateUUID(targetID) {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}

		viewerID := optionalUserID(r)
		resp, err := fetchUserProfile(r.Context(), pool, targetID, viewerID)
		if err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("POST /api/users/{id}/follow", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		targetID := r.PathValue("id")
		if !security.ValidateUUID(targetID) {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}
		if userID == targetID {
			http.Error(w, "cannot follow yourself", http.StatusBadRequest)
			return
		}

		tag, err := pool.Exec(r.Context(), `
			DELETE FROM follows WHERE follower_id = $1 AND following_id = $2
		`, userID, targetID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		following := false
		if tag.RowsAffected() == 0 {
			_, err = pool.Exec(r.Context(), `
				INSERT INTO follows (follower_id, following_id) VALUES ($1, $2)
			`, userID, targetID)
			if err != nil {
				http.Error(w, "user not found", http.StatusNotFound)
				return
			}
			following = true
			createNotification(r.Context(), pool, targetID, userID, "follow", "", "подписался на вас")
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"following": following})
	})

	mux.HandleFunc("GET /api/users/{id}/followers", func(w http.ResponseWriter, r *http.Request) {
		targetID := r.PathValue("id")
		if !security.ValidateUUID(targetID) {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}
		viewerID := optionalUserID(r)

		rows, err := pool.Query(r.Context(), `
			SELECT u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
			       COALESCE(u.bio, ''), COALESCE(u.avatar, ''), u.is_private,
			       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#8372F8'),
			       COALESCE(u.avatar_position, 'right'),
			       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
			       (SELECT COUNT(*) FROM follows f2 WHERE f2.following_id = u.id),
			       (SELECT COUNT(*) FROM follows f2 WHERE f2.follower_id = u.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(
			           SELECT 1 FROM follows f3 WHERE f3.follower_id::text = $2 AND f3.following_id = u.id
			       ) END
			FROM follows f
			JOIN users u ON u.id = f.follower_id
			WHERE f.following_id = $1
			ORDER BY f.created_at DESC
			LIMIT 100
		`, targetID, viewerID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.UserProfile, 0)
		for rows.Next() {
			var u artwork.UserProfile
			if err := rows.Scan(
				&u.ID, &u.Username, &u.FirstName, &u.LastName,
				&u.Bio, &u.Avatar, &u.IsPrivate,
				&u.BannerType, &u.BannerBackground, &u.AvatarPosition,
				&u.ArtworksCount, &u.FollowersCount, &u.FollowingCount,
				&u.IsFollowing,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, u)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/users/{id}/following", func(w http.ResponseWriter, r *http.Request) {
		targetID := r.PathValue("id")
		if !security.ValidateUUID(targetID) {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}
		viewerID := optionalUserID(r)

		rows, err := pool.Query(r.Context(), `
			SELECT u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
			       COALESCE(u.bio, ''), COALESCE(u.avatar, ''), u.is_private,
			       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#8372F8'),
			       COALESCE(u.avatar_position, 'right'),
			       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
			       (SELECT COUNT(*) FROM follows f2 WHERE f2.following_id = u.id),
			       (SELECT COUNT(*) FROM follows f2 WHERE f2.follower_id = u.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(
			           SELECT 1 FROM follows f3 WHERE f3.follower_id::text = $2 AND f3.following_id = u.id
			       ) END
			FROM follows f
			JOIN users u ON u.id = f.following_id
			WHERE f.follower_id = $1
			ORDER BY f.created_at DESC
			LIMIT 100
		`, targetID, viewerID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.UserProfile, 0)
		for rows.Next() {
			var u artwork.UserProfile
			if err := rows.Scan(
				&u.ID, &u.Username, &u.FirstName, &u.LastName,
				&u.Bio, &u.Avatar, &u.IsPrivate,
				&u.BannerType, &u.BannerBackground, &u.AvatarPosition,
				&u.ArtworksCount, &u.FollowersCount, &u.FollowingCount,
				&u.IsFollowing,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, u)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/artworks", func(w http.ResponseWriter, r *http.Request) {
		viewerID := optionalUserID(r)
		limit := 14
		offset := 0
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 && n <= 50 {
				limit = n
			}
		}
		if rawOffset := strings.TrimSpace(r.URL.Query().Get("offset")); rawOffset != "" {
			if n, err := strconv.Atoi(rawOffset); err == nil && n >= 0 {
				offset = n
			}
		}
		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       CASE WHEN $1 = '' THEN false ELSE EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id::text = $1) END,
			       CASE WHEN $1 = '' THEN false ELSE EXISTS(SELECT 1 FROM bookmarks b WHERE b.artwork_id = a.id AND b.user_id::text = $1) END
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE u.is_private = false OR ($1 <> '' AND u.id::text = $1)
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT $2 OFFSET $3
		`, viewerID, limit, offset)
		if err != nil {
			log.Printf("query artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.FeedArtwork, 0)
		for rows.Next() {
			var item artwork.FeedArtwork
			if err := rows.Scan(
				&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
				&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.CreatedAt,
				&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
				&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
			); err != nil {
				log.Printf("scan artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			item.UserID = item.AuthorID
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/artworks/search", func(w http.ResponseWriter, r *http.Request) {
		q := truncateRunes(r.URL.Query().Get("q"), 80)
		if q == "" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("[]"))
			return
		}
		viewerID := optionalUserID(r)
		pattern := "%" + q + "%"
		tagQuery := strings.ToLower(strings.TrimPrefix(q, "#"))

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       CASE WHEN $3 = '' THEN false ELSE EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id::text = $3) END,
			       CASE WHEN $3 = '' THEN false ELSE EXISTS(SELECT 1 FROM bookmarks b WHERE b.artwork_id = a.id AND b.user_id::text = $3) END
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE u.is_private = false AND (
				a.title ILIKE $1 OR
				a.description ILIKE $1 OR
				u.username ILIKE $1 OR
				u.first_name ILIKE $1 OR
				$2 = ANY(a.tags)
			)
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT 40
		`, pattern, tagQuery, viewerID)
		if err != nil {
			log.Printf("search artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.FeedArtwork, 0)
		for rows.Next() {
			var item artwork.FeedArtwork
			if err := rows.Scan(
				&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
				&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.CreatedAt,
				&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
				&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
			); err != nil {
				log.Printf("scan search artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			item.UserID = item.AuthorID
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/artworks/{id}", func(w http.ResponseWriter, r *http.Request) {
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}
		viewerID := optionalUserID(r)

		var item artwork.FeedArtwork
		err := pool.QueryRow(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id::text = $2) END,
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM bookmarks b WHERE b.artwork_id = a.id AND b.user_id::text = $2) END
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE a.id = $1
		`, artworkID, viewerID).Scan(
			&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
			&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.CreatedAt,
			&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
			&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
		)
		if err != nil {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}
		item.UserID = item.AuthorID

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(item)
	})

	mux.HandleFunc("GET /api/users/{id}/artworks", func(w http.ResponseWriter, r *http.Request) {
		targetID := r.PathValue("id")
		if !security.ValidateUUID(targetID) {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}

		var isPrivate bool
		if err := pool.QueryRow(r.Context(), `SELECT is_private FROM users WHERE id = $1`, targetID).Scan(&isPrivate); err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		viewerID := optionalUserID(r)
		if isPrivate && viewerID != targetID {
			var isFollowing bool
			if viewerID != "" {
				_ = pool.QueryRow(r.Context(), `
					SELECT EXISTS(SELECT 1 FROM follows WHERE follower_id = $1 AND following_id = $2)
				`, viewerID, targetID).Scan(&isFollowing)
			}
			if !isFollowing {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte("[]"))
				return
			}
		}

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id::text = $2) END,
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM bookmarks b WHERE b.artwork_id = a.id AND b.user_id::text = $2) END
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE a.user_id = $1
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT 50
		`, targetID, viewerID)
		if err != nil {
			log.Printf("query user artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.FeedArtwork, 0)
		for rows.Next() {
			var item artwork.FeedArtwork
			if err := rows.Scan(
				&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
				&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.CreatedAt,
				&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
				&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
			); err != nil {
				log.Printf("scan artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			item.UserID = item.AuthorID
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/artworks/{id}/report", func(w http.ResponseWriter, r *http.Request) {
		reporterID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		artworkID := r.PathValue("id")
		if artworkID == "" {
			http.Error(w, "artwork id is required", http.StatusBadRequest)
			return
		}

		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		reason := strings.TrimSpace(req.Reason)
		switch reason {
		case "ai_generated", "nsfw", "stolen_art", "spam_or_harassment", "other":
		default:
			http.Error(w, "invalid reason", http.StatusBadRequest)
			return
		}

		_, err = pool.Exec(r.Context(), `
			INSERT INTO reports (artwork_id, reporter_id, reason)
			VALUES ($1, $2, $3)
			ON CONFLICT (artwork_id, reporter_id) DO NOTHING
		`, artworkID, reporterID, reason)
		if err != nil {
			log.Printf("insert report: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		marked := false
		if reason == "ai_generated" {
			var count int
			err = pool.QueryRow(r.Context(), `
				SELECT COUNT(*)
				FROM reports
				WHERE artwork_id = $1 AND reason = 'ai_generated'
			`, artworkID).Scan(&count)
			if err != nil {
				log.Printf("count reports: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}

			if count >= 3 {
				_, err = pool.Exec(r.Context(), `
					WITH updated_art AS (
						UPDATE artworks
						SET is_ai_slop_marked = true
						WHERE id = $1
						RETURNING user_id
					)
					UPDATE users
					SET is_ai_slop_marked = true
					WHERE id IN (SELECT user_id FROM updated_art)
				`, artworkID)
				if err != nil {
					log.Printf("mark ai slop: %v", err)
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				marked = true
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"marked": marked,
		})
	})

	mux.HandleFunc("POST /api/artworks", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var isSlopMarked bool
		err = pool.QueryRow(r.Context(), `
			SELECT is_ai_slop_marked FROM users WHERE id = $1
		`, userID).Scan(&isSlopMarked)
		if err != nil {
			log.Printf("check slop status: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if isSlopMarked {
			http.Error(w, "account is marked as AI SLOP", http.StatusForbidden)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxArtworkBytes+(1<<20))
		if err := r.ParseMultipartForm(maxArtworkBytes); err != nil {
			http.Error(w, "file too large or invalid form", http.StatusBadRequest)
			return
		}

		title := truncateRunes(r.FormValue("title"), maxArtworkTitleRunes)
		if title == "" {
			title = "Без названия"
		}
		description := truncateRunes(r.FormValue("description"), maxArtworkDescRunes)
		externalLink := truncateRunes(r.FormValue("external_link"), 300)
		tags := parseTags(r.FormValue("tags"))
		allowComments := !strings.EqualFold(strings.TrimSpace(r.FormValue("allow_comments")), "false")
		groupIDRaw := strings.TrimSpace(r.FormValue("group_id"))
		var groupID *string
		if groupIDRaw != "" {
			if !security.ValidateUUID(groupIDRaw) {
				http.Error(w, "invalid group_id", http.StatusBadRequest)
				return
			}
			var isMember bool
			if err := pool.QueryRow(r.Context(), `
				SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2)
			`, groupIDRaw, userID).Scan(&isMember); err != nil || !isMember {
				http.Error(w, "join group before posting artwork to it", http.StatusForbidden)
				return
			}
			groupID = &groupIDRaw
		}

		file, _, err := r.FormFile("image")
		if err != nil {
			http.Error(w, "image file is required", http.StatusBadRequest)
			return
		}
		defer file.Close()

		data, err := io.ReadAll(io.LimitReader(file, maxArtworkBytes+1))
		if err != nil {
			http.Error(w, "failed to read file", http.StatusInternalServerError)
			return
		}
		if int64(len(data)) > maxArtworkBytes {
			http.Error(w, "file too large (max 15 MB)", http.StatusBadRequest)
			return
		}

		ext, contentType, width, height, err := security.ValidateImageUpload(data, maxImageDimension, maxImageDimension)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		key, imageURL, err := store.Save(r.Context(), bytes.NewReader(data), ext, contentType)
		if err != nil {
			log.Printf("save image: %v", err)
			http.Error(w, "failed to save image", http.StatusInternalServerError)
			return
		}

		var a artwork.Artwork
		a.UserID = userID
		a.Title = title
		a.Description = description
		a.ImageURL = imageURL
		a.Width = width
		a.Height = height
		a.Tags = tags
		a.ExternalLink = externalLink
		a.AllowComments = allowComments
		a.GroupID = groupID

		err = pool.QueryRow(r.Context(), `
			INSERT INTO artworks (user_id, title, description, image_url, width, height, tags, external_link, allow_comments, group_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, created_at
		`, userID, a.Title, a.Description, a.ImageURL, a.Width, a.Height, a.Tags, a.ExternalLink, a.AllowComments, a.GroupID).Scan(&a.ID, &a.CreatedAt)
		if err != nil {
			_ = store.Delete(r.Context(), key)
			log.Printf("insert artwork: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(a)
	})


	mux.HandleFunc("DELETE /api/artworks/{id}", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}

		var imageURL string
		err = pool.QueryRow(r.Context(), `
			DELETE FROM artworks WHERE id = $1 AND user_id = $2 RETURNING image_url
		`, artworkID, userID).Scan(&imageURL)
		if err != nil {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}
		if key := storageKeyFromURL(imageURL); key != "" {
			_ = store.Delete(r.Context(), key)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /api/artworks/{id}/like", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}

		var ownerID, title string
		if err := pool.QueryRow(r.Context(), `SELECT user_id, title FROM artworks WHERE id = $1`, artworkID).Scan(&ownerID, &title); err != nil {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}

		tag, err := pool.Exec(r.Context(), `
			DELETE FROM likes WHERE user_id = $1 AND artwork_id = $2
		`, userID, artworkID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		liked := false
		if tag.RowsAffected() == 0 {
			if _, err := pool.Exec(r.Context(), `INSERT INTO likes (user_id, artwork_id) VALUES ($1, $2)`, userID, artworkID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			liked = true
			createNotification(r.Context(), pool, ownerID, userID, "like", artworkID, fmt.Sprintf("оценил ваш арт «%s»", title))
		}

		var count int
		_ = pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM likes WHERE artwork_id = $1`, artworkID).Scan(&count)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"liked":       liked,
			"likes_count": count,
		})
	})

	mux.HandleFunc("GET /api/artworks/{id}/comments", func(w http.ResponseWriter, r *http.Request) {
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}

		rows, err := pool.Query(r.Context(), `
			SELECT c.id, c.artwork_id, u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''),
			       c.text, c.created_at
			FROM comments c
			JOIN users u ON u.id = c.user_id
			WHERE c.artwork_id = $1
			ORDER BY c.created_at DESC
			LIMIT 100
		`, artworkID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.Comment, 0)
		for rows.Next() {
			var c artwork.Comment
			if err := rows.Scan(
				&c.ID, &c.ArtworkID, &c.UserID, &c.Username,
				&c.FirstName, &c.LastName, &c.Avatar,
				&c.Text, &c.CreatedAt,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, c)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/artworks/{id}/comments", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}

		var req struct {
			Text string `json:"text"`
		}
		if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		text := truncateRunes(req.Text, maxCommentRunes)
		if text == "" {
			http.Error(w, "comment text is required", http.StatusBadRequest)
			return
		}

		var ownerID string
		var allowComments bool
		if err := pool.QueryRow(r.Context(), `
			SELECT user_id, allow_comments FROM artworks WHERE id = $1
		`, artworkID).Scan(&ownerID, &allowComments); err != nil {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}
		if !allowComments {
			http.Error(w, "comments are disabled", http.StatusForbidden)
			return
		}

		var c artwork.Comment
		c.ArtworkID = artworkID
		c.UserID = userID
		c.Text = text
		if err := pool.QueryRow(r.Context(), `
			INSERT INTO comments (artwork_id, user_id, text)
			VALUES ($1, $2, $3)
			RETURNING id, created_at
		`, artworkID, userID, text).Scan(&c.ID, &c.CreatedAt); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		_ = pool.QueryRow(r.Context(), `
			SELECT username, COALESCE(first_name, ''), COALESCE(last_name, ''), COALESCE(avatar, '')
			FROM users WHERE id = $1
		`, userID).Scan(&c.Username, &c.FirstName, &c.LastName, &c.Avatar)

		createNotification(r.Context(), pool, ownerID, userID, "comment", artworkID, fmt.Sprintf("оставил комментарий: «%s»", truncateRunes(text, 60)))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(c)
	})

	mux.HandleFunc("GET /api/bookmarks", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id = $1),
			       true
			FROM bookmarks b
			JOIN artworks a ON a.id = b.artwork_id
			JOIN users u ON u.id = a.user_id
			WHERE b.user_id = $1
			ORDER BY b.created_at DESC
			LIMIT 50
		`, userID)
		if err != nil {
			log.Printf("query bookmarks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.FeedArtwork, 0)
		for rows.Next() {
			var item artwork.FeedArtwork
			if err := rows.Scan(
				&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
				&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.CreatedAt,
				&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
				&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			item.UserID = item.AuthorID
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/artworks/{id}/bookmark", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		artworkID := r.PathValue("id")
		if !security.ValidateUUID(artworkID) {
			http.Error(w, "invalid artwork id", http.StatusBadRequest)
			return
		}

		var ownerID string
		if err := pool.QueryRow(r.Context(), `SELECT user_id FROM artworks WHERE id = $1`, artworkID).Scan(&ownerID); err != nil {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}

		tag, err := pool.Exec(r.Context(), `
			DELETE FROM bookmarks WHERE user_id = $1 AND artwork_id = $2
		`, userID, artworkID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		bookmarked := false
		if tag.RowsAffected() == 0 {
			if _, err := pool.Exec(r.Context(), `INSERT INTO bookmarks (user_id, artwork_id) VALUES ($1, $2)`, userID, artworkID); err != nil {
				http.Error(w, "artwork not found", http.StatusNotFound)
				return
			}
			bookmarked = true
			createNotification(r.Context(), pool, ownerID, userID, "save", artworkID, "сохранил ваш арт в коллекцию")
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"bookmarked": bookmarked})
	})

	mux.HandleFunc("GET /api/notifications", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		rows, err := pool.Query(r.Context(), `
			SELECT n.id, n.type, u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''),
			       COALESCE(n.artwork_id::text, ''), COALESCE(a.title, ''), COALESCE(a.image_url, ''),
			       COALESCE(n.text, ''), n.is_read, n.created_at
			FROM notifications n
			JOIN users u ON u.id = n.actor_id
			LEFT JOIN artworks a ON a.id = n.artwork_id
			WHERE n.user_id = $1
			ORDER BY n.created_at DESC
			LIMIT 50
		`, userID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.Notification, 0)
		for rows.Next() {
			var n artwork.Notification
			if err := rows.Scan(
				&n.ID, &n.Type, &n.ActorID, &n.Username,
				&n.FirstName, &n.LastName, &n.Avatar,
				&n.ArtworkID, &n.ArtworkTitle, &n.ArtworkURL,
				&n.Text, &n.IsRead, &n.CreatedAt,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, n)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/notifications/read-all", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if _, err := pool.Exec(r.Context(), `UPDATE notifications SET is_read = true WHERE user_id = $1`, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /api/notifications/{id}/read", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		notifID := r.PathValue("id")
		if !security.ValidateUUID(notifID) {
			http.Error(w, "invalid notification id", http.StatusBadRequest)
			return
		}
		if _, err := pool.Exec(r.Context(), `UPDATE notifications SET is_read = true WHERE id = $1 AND user_id = $2`, notifID, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	authLimiter := security.NewRateLimiter(15, time.Minute)
	apiLimiter := security.NewRateLimiter(120, time.Minute)

	server := &http.Server{
		Addr:           ":" + port,
		Handler:        security.Middleware(mux, authLimiter, apiLimiter),
		ReadTimeout:    15 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Printf("Server listening on http://localhost:%s", port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}
