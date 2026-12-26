package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"backend/auth"
	"backend/db"
	"backend/models/artwork"
	"backend/storage"

	"github.com/joho/godotenv"
)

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

	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		jwtSecret = "dev-secret-change-me"
	}
	secret := []byte(jwtSecret)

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
		if len(header) < 8 || header[:7] != "Bearer " {
			return "", fmt.Errorf("missing token")
		}
		return auth.ParseToken(header[7:], secret)
	}

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			http.Error(w, "db down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	mux.HandleFunc("POST /api/auth/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Username == "" || req.Email == "" || len(req.Password) < 6 {
			http.Error(w, "username, email and password (min 6 chars) required", http.StatusBadRequest)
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
		`, req.Username, req.Email, hash).Scan(&userID)
		if err != nil {
			http.Error(w, "user already exists", http.StatusConflict)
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
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		var userID, hash string
		err := pool.QueryRow(r.Context(), `
			SELECT id, password_hash FROM users WHERE email = $1
		`, req.Email).Scan(&userID, &hash)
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

	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var resp artwork.UserProfile
		err = pool.QueryRow(r.Context(), `
			SELECT u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
			       COALESCE(u.avatar, ''), u.is_private,
			       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#7B61FF'),
			       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id)
			FROM users u
			WHERE u.id = $1
		`, userID).Scan(
			&resp.ID, &resp.Username, &resp.FirstName, &resp.LastName,
			&resp.Avatar, &resp.IsPrivate, &resp.BannerType, &resp.BannerBackground,
			&resp.ArtworksCount, &resp.FollowersCount, &resp.FollowingCount,
		)
		if err != nil {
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
			FirstName *string `json:"firstname"`
			LastName  *string `json:"lastname"`
			IsPrivate *bool   `json:"isprivate"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		if req.FirstName != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET first_name = $1 WHERE id = $2`, strings.TrimSpace(*req.FirstName), userID)
		}
		if req.LastName != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET last_name = $1 WHERE id = $2`, strings.TrimSpace(*req.LastName), userID)
		}
		if req.IsPrivate != nil {
			_, _ = pool.Exec(r.Context(), `UPDATE users SET is_private = $1 WHERE id = $2`, *req.IsPrivate, userID)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
	})

	mux.HandleFunc("GET /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		targetID := r.PathValue("id")
		var resp artwork.UserProfile
		err := pool.QueryRow(r.Context(), `
			SELECT u.id, u.username,
			       COALESCE(u.first_name, ''), COALESCE(u.last_name, ''),
			       COALESCE(u.avatar, ''), u.is_private,
			       COALESCE(u.banner_type, 'color'), COALESCE(u.banner_bg, '#7B61FF'),
			       (SELECT COUNT(*) FROM artworks a WHERE a.user_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id),
			       (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id)
			FROM users u
			WHERE u.id = $1
		`, targetID).Scan(
			&resp.ID, &resp.Username, &resp.FirstName, &resp.LastName,
			&resp.Avatar, &resp.IsPrivate, &resp.BannerType, &resp.BannerBackground,
			&resp.ArtworksCount, &resp.FollowersCount, &resp.FollowingCount,
		)
		if err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("PATCH /api/me/avatar", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if err := r.ParseMultipartForm(10 << 20); err != nil {
			http.Error(w, "file too large or invalid form", http.StatusBadRequest)
			return
		}

		file, fh, err := r.FormFile("image")
		if err != nil {
			http.Error(w, "image file is required", http.StatusBadRequest)
			return
		}
		defer file.Close()

		ext := strings.ToLower(filepath.Ext(fh.Filename))
		if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".gif" {
			http.Error(w, "only png, jpg, jpeg, gif allowed", http.StatusBadRequest)
			return
		}

		data, err := io.ReadAll(io.LimitReader(file, 10<<20))
		if err != nil {
			http.Error(w, "failed to read file", http.StatusInternalServerError)
			return
		}

		contentType := http.DetectContentType(data)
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

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"avatar": avatarURL,
		})
	})

	mux.HandleFunc("PATCH /api/me/banner", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "multipart/form-data") {
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				http.Error(w, "file too large or invalid form", http.StatusBadRequest)
				return
			}
			file, fh, err := r.FormFile("image")
			if err != nil {
				http.Error(w, "image file is required", http.StatusBadRequest)
				return
			}
			defer file.Close()

			ext := strings.ToLower(filepath.Ext(fh.Filename))
			if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".gif" {
				http.Error(w, "only png, jpg, jpeg, gif allowed", http.StatusBadRequest)
				return
			}

			data, err := io.ReadAll(io.LimitReader(file, 10<<20))
			if err != nil {
				http.Error(w, "failed to read file", http.StatusInternalServerError)
				return
			}

			contentType := http.DetectContentType(data)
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
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !strings.HasPrefix(req.Color, "#") {
			http.Error(w, "invalid hex color", http.StatusBadRequest)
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

	mux.HandleFunc("POST /api/users/{id}/follow", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		targetID := r.PathValue("id")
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
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"following": following})
	})

	mux.HandleFunc("GET /api/artworks", func(w http.ResponseWriter, r *http.Request) {
		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, a.image_url, a.width, a.height,
			       u.id, u.username, COALESCE(u.avatar, '')
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT 20
		`)
		if err != nil {
			log.Printf("query artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		type feedItem struct {
			artwork.Artwork
			AuthorID string `json:"author_id"`
			Username string `json:"username"`
			Avatar   string `json:"avatar"`
		}

		items := make([]feedItem, 0)
		for rows.Next() {
			var item feedItem
			if err := rows.Scan(
				&item.ID, &item.Title, &item.ImageURL, &item.Width, &item.Height,
				&item.AuthorID, &item.Username, &item.Avatar,
			); err != nil {
				log.Printf("scan artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/artworks/search", func(w http.ResponseWriter, r *http.Request) {
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		if q == "" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("[]"))
			return
		}
		pattern := "%" + q + "%"

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, a.image_url, a.width, a.height,
			       u.id, u.username, COALESCE(u.avatar, '')
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE a.title ILIKE $1 OR u.username ILIKE $1
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT 30
		`, pattern)
		if err != nil {
			log.Printf("search artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		type feedItem struct {
			artwork.Artwork
			AuthorID string `json:"author_id"`
			Username string `json:"username"`
			Avatar   string `json:"avatar"`
		}

		items := make([]feedItem, 0)
		for rows.Next() {
			var item feedItem
			if err := rows.Scan(
				&item.ID, &item.Title, &item.ImageURL, &item.Width, &item.Height,
				&item.AuthorID, &item.Username, &item.Avatar,
			); err != nil {
				log.Printf("scan search artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/users/{id}/artworks", func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		rows, err := pool.Query(r.Context(), `
			SELECT id, title, image_url, width, height
			FROM artworks
			WHERE user_id = $1
			ORDER BY created_at DESC, id DESC
			LIMIT 50
		`, userID)
		if err != nil {
			log.Printf("query user artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		artworks := make([]artwork.Artwork, 0)
		for rows.Next() {
			var a artwork.Artwork
			if err := rows.Scan(&a.ID, &a.Title, &a.ImageURL, &a.Width, &a.Height); err != nil {
				log.Printf("scan artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			artworks = append(artworks, a)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(artworks)
	})

	mux.HandleFunc("POST /api/artworks", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if err := r.ParseMultipartForm(15 << 20); err != nil {
			http.Error(w, "file too large or invalid form", http.StatusBadRequest)
			return
		}

		title := strings.TrimSpace(r.FormValue("title"))
		if title == "" {
			http.Error(w, "title is required", http.StatusBadRequest)
			return
		}

		file, fh, err := r.FormFile("image")
		if err != nil {
			http.Error(w, "image file is required", http.StatusBadRequest)
			return
		}
		defer file.Close()

		ext := strings.ToLower(filepath.Ext(fh.Filename))
		if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".gif" {
			http.Error(w, "only png, jpg, jpeg, gif allowed", http.StatusBadRequest)
			return
		}

		data, err := io.ReadAll(io.LimitReader(file, 15<<20))
		if err != nil {
			http.Error(w, "failed to read file", http.StatusInternalServerError)
			return
		}

		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			http.Error(w, "invalid image", http.StatusBadRequest)
			return
		}

		contentType := http.DetectContentType(data)
		key, imageURL, err := store.Save(r.Context(), bytes.NewReader(data), ext, contentType)
		if err != nil {
			log.Printf("save image: %v", err)
			http.Error(w, "failed to save image", http.StatusInternalServerError)
			return
		}

		var a artwork.Artwork
		a.Title = title
		a.ImageURL = imageURL
		a.Width = cfg.Width
		a.Height = cfg.Height

		err = pool.QueryRow(r.Context(), `
			INSERT INTO artworks (user_id, title, image_url, width, height)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING id
		`, userID, a.Title, a.ImageURL, a.Width, a.Height).Scan(&a.ID)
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

		tag, err := pool.Exec(r.Context(), `
			DELETE FROM artworks WHERE id = $1 AND user_id = $2
		`, artworkID, userID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if tag.RowsAffected() == 0 {
			http.Error(w, "artwork not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /api/bookmarks", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, a.image_url, a.width, a.height,
			       u.id, u.username, COALESCE(u.avatar, '')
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

		type feedItem struct {
			artwork.Artwork
			AuthorID string `json:"author_id"`
			Username string `json:"username"`
			Avatar   string `json:"avatar"`
		}

		items := make([]feedItem, 0)
		for rows.Next() {
			var item feedItem
			if err := rows.Scan(
				&item.ID, &item.Title, &item.ImageURL, &item.Width, &item.Height,
				&item.AuthorID, &item.Username, &item.Avatar,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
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

		tag, err := pool.Exec(r.Context(), `
			DELETE FROM bookmarks WHERE user_id = $1 AND artwork_id = $2
		`, userID, artworkID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		bookmarked := false
		if tag.RowsAffected() == 0 {
			_, err = pool.Exec(r.Context(), `
				INSERT INTO bookmarks (user_id, artwork_id) VALUES ($1, $2)
			`, userID, artworkID)
			if err != nil {
				http.Error(w, "artwork not found", http.StatusNotFound)
				return
			}
			bookmarked = true
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"bookmarked": bookmarked})
	})

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      corsMiddleware(mux),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Printf("Server listening on http://localhost:%s", port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}
