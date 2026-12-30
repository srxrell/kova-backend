package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"backend/models/artwork"
	"backend/security"
	"backend/storage"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxGroupNameRunes    = 50
	maxGroupDescRunes    = 300
	maxGroupStyleRunes   = 32
	maxGroupMessageRunes = 1000
)

func normalizeSkillLevel(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "beginner", "intermediate", "pro":
		return strings.ToLower(strings.TrimSpace(raw)), true
	default:
		return "", false
	}
}

func registerGroupRoutes(
	mux *http.ServeMux,
	pool *pgxpool.Pool,
	store storage.Storage,
	getUserID func(*http.Request) (string, error),
	optionalUserID func(*http.Request) string,
) {
	mux.HandleFunc("GET /api/groups", func(w http.ResponseWriter, r *http.Request) {
		viewerID := optionalUserID(r)
		styleTag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r.URL.Query().Get("style_tag"), "#")))
		skillLevel := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("skill_level")))

		rows, err := pool.Query(r.Context(), `
			SELECT g.id, g.name, g.avatar_url, g.description, g.style_tag, g.skill_level, g.creator_id, g.created_at,
			       (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id),
			       CASE WHEN $1 = '' THEN false ELSE EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id::text = $1) END
			FROM groups g
			WHERE ($2 = '' OR LOWER(g.style_tag) = $2)
			  AND ($3 = '' OR LOWER(g.skill_level) = $3)
			ORDER BY g.created_at DESC, g.id DESC
			LIMIT 60
		`, viewerID, styleTag, skillLevel)
		if err != nil {
			log.Printf("query groups: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.Group, 0)
		for rows.Next() {
			var g artwork.Group
			if err := rows.Scan(
				&g.ID, &g.Name, &g.AvatarURL, &g.Description, &g.StyleTag, &g.SkillLevel, &g.CreatorID, &g.CreatedAt,
				&g.MemberCount, &g.IsMember,
			); err != nil {
				log.Printf("scan group: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, g)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/groups", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var isSlopMarked bool
		if err := pool.QueryRow(r.Context(), `SELECT is_ai_slop_marked FROM users WHERE id = $1`, userID).Scan(&isSlopMarked); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if isSlopMarked {
			http.Error(w, "account is marked as AI SLOP", http.StatusForbidden)
			return
		}

		var name, description, styleTag, skillRaw string
		var avatarData []byte
		var avatarExt, avatarContentType string

		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "multipart/form-data") {
			r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
			if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
				http.Error(w, "file too large or invalid form", http.StatusBadRequest)
				return
			}
			name = truncateRunes(r.FormValue("name"), maxGroupNameRunes)
			description = truncateRunes(r.FormValue("description"), maxGroupDescRunes)
			styleTag = strings.ToLower(truncateRunes(strings.TrimPrefix(r.FormValue("style_tag"), "#"), maxGroupStyleRunes))
			skillRaw = r.FormValue("skill_level")

			file, _, ferr := r.FormFile("avatar")
			if ferr == nil {
				defer file.Close()
				data, rerr := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
				if rerr != nil {
					http.Error(w, "failed to read avatar", http.StatusInternalServerError)
					return
				}
				if int64(len(data)) > maxAvatarBytes {
					http.Error(w, "file too large (max 10 MB)", http.StatusBadRequest)
					return
				}
				ext, contentType, _, _, verr := security.ValidateImageUpload(data, maxImageDimension, maxImageDimension)
				if verr != nil {
					http.Error(w, verr.Error(), http.StatusBadRequest)
					return
				}
				avatarData = data
				avatarExt = ext
				avatarContentType = contentType
			}
		} else {
			var req struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				StyleTag    string `json:"style_tag"`
				SkillLevel  string `json:"skill_level"`
			}
			if err := security.DecodeJSON(w, r, &req, maxJSONBodyBytes); err != nil {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}
			name = truncateRunes(req.Name, maxGroupNameRunes)
			description = truncateRunes(req.Description, maxGroupDescRunes)
			styleTag = strings.ToLower(truncateRunes(strings.TrimPrefix(req.StyleTag, "#"), maxGroupStyleRunes))
			skillRaw = req.SkillLevel
		}

		if name == "" || styleTag == "" {
			http.Error(w, "name and style_tag are required", http.StatusBadRequest)
			return
		}
		skillLevel, ok := normalizeSkillLevel(skillRaw)
		if !ok {
			http.Error(w, "skill_level must be beginner, intermediate, or pro", http.StatusBadRequest)
			return
		}

		var avatarURL *string
		var savedKey string
		if len(avatarData) > 0 {
			key, urlStr, serr := store.Save(r.Context(), bytes.NewReader(avatarData), avatarExt, avatarContentType)
			if serr != nil {
				log.Printf("save group avatar: %v", serr)
				http.Error(w, "failed to save avatar", http.StatusInternalServerError)
				return
			}
			savedKey = key
			avatarURL = &urlStr
		}

		var descPtr *string
		if description != "" {
			descPtr = &description
		}

		tx, err := pool.Begin(r.Context())
		if err != nil {
			if savedKey != "" {
				_ = store.Delete(r.Context(), savedKey)
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer tx.Rollback(r.Context())

		var g artwork.Group
		err = tx.QueryRow(r.Context(), `
			INSERT INTO groups (name, avatar_url, description, style_tag, skill_level, creator_id)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, name, avatar_url, description, style_tag, skill_level, creator_id, created_at
		`, name, avatarURL, descPtr, styleTag, skillLevel, userID).Scan(
			&g.ID, &g.Name, &g.AvatarURL, &g.Description, &g.StyleTag, &g.SkillLevel, &g.CreatorID, &g.CreatedAt,
		)
		if err != nil {
			if savedKey != "" {
				_ = store.Delete(r.Context(), savedKey)
			}
			log.Printf("insert group: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if _, err := tx.Exec(r.Context(), `
			INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING
		`, g.ID, userID); err != nil {
			if savedKey != "" {
				_ = store.Delete(r.Context(), savedKey)
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if err := tx.Commit(r.Context()); err != nil {
			if savedKey != "" {
				_ = store.Delete(r.Context(), savedKey)
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		g.MemberCount = 1
		g.IsMember = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(g)
	})

	mux.HandleFunc("GET /api/groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}
		viewerID := optionalUserID(r)

		var g artwork.Group
		err := pool.QueryRow(r.Context(), `
			SELECT g.id, g.name, g.avatar_url, g.description, g.style_tag, g.skill_level, g.creator_id, g.created_at,
			       (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id::text = $2) END
			FROM groups g
			WHERE g.id = $1
		`, groupID, viewerID).Scan(
			&g.ID, &g.Name, &g.AvatarURL, &g.Description, &g.StyleTag, &g.SkillLevel, &g.CreatorID, &g.CreatedAt,
			&g.MemberCount, &g.IsMember,
		)
		if err != nil {
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(g)
	})

	mux.HandleFunc("POST /api/groups/{id}/join", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}

		var exists bool
		if err := pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM groups WHERE id = $1)`, groupID).Scan(&exists); err != nil || !exists {
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}

		if _, err := pool.Exec(r.Context(), `
			INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING
		`, groupID, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		var count int
		_ = pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM group_members WHERE group_id = $1`, groupID).Scan(&count)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"is_member":    true,
			"member_count": count,
		})
	})

	mux.HandleFunc("DELETE /api/groups/{id}/leave", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}

		if _, err := pool.Exec(r.Context(), `
			DELETE FROM group_members WHERE group_id = $1 AND user_id = $2
		`, groupID, userID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		var count int
		_ = pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM group_members WHERE group_id = $1`, groupID).Scan(&count)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"is_member":    false,
			"member_count": count,
		})
	})

	mux.HandleFunc("GET /api/groups/{id}/artworks", func(w http.ResponseWriter, r *http.Request) {
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}
		viewerID := optionalUserID(r)

		rows, err := pool.Query(r.Context(), `
			SELECT a.id, a.title, COALESCE(a.description, ''), a.image_url, a.width, a.height,
			       COALESCE(a.tags, '{}'), COALESCE(a.external_link, ''), a.allow_comments, a.is_ai_slop_marked, a.group_id, a.created_at,
			       u.id, u.username, COALESCE(u.first_name, ''), COALESCE(u.last_name, ''), COALESCE(u.avatar, ''), u.is_ai_slop_marked,
			       (SELECT COUNT(*) FROM likes l WHERE l.artwork_id = a.id),
			       (SELECT COUNT(*) FROM comments c WHERE c.artwork_id = a.id),
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM likes l WHERE l.artwork_id = a.id AND l.user_id::text = $2) END,
			       CASE WHEN $2 = '' THEN false ELSE EXISTS(SELECT 1 FROM bookmarks b WHERE b.artwork_id = a.id AND b.user_id::text = $2) END
			FROM artworks a
			JOIN users u ON u.id = a.user_id
			WHERE a.group_id = $1
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT 50
		`, groupID, viewerID)
		if err != nil {
			log.Printf("query group artworks: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.FeedArtwork, 0)
		for rows.Next() {
			var item artwork.FeedArtwork
			if err := rows.Scan(
				&item.ID, &item.Title, &item.Description, &item.ImageURL, &item.Width, &item.Height,
				&item.Tags, &item.ExternalLink, &item.AllowComments, &item.IsAISlopMarked, &item.GroupID, &item.CreatedAt,
				&item.AuthorID, &item.AuthorUsername, &item.AuthorFirstName, &item.AuthorLastName, &item.AuthorAvatar, &item.AuthorIsAISlopMarked,
				&item.LikesCount, &item.CommentsCount, &item.IsLiked, &item.IsBookmarked,
			); err != nil {
				log.Printf("scan group artwork: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			item.UserID = item.AuthorID
			items = append(items, item)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("GET /api/groups/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}

		limit := 50
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
				limit = n
			}
		}

		rows, err := pool.Query(r.Context(), `
			SELECT sub.id, sub.group_id, sub.user_id, sub.username, sub.first_name, sub.last_name, sub.avatar, sub.content, sub.created_at
			FROM (
				SELECT m.id, m.group_id, m.user_id, u.username, COALESCE(u.first_name, '') AS first_name,
				       COALESCE(u.last_name, '') AS last_name, COALESCE(u.avatar, '') AS avatar, m.content, m.created_at
				FROM group_messages m
				JOIN users u ON u.id = m.user_id
				WHERE m.group_id = $1
				ORDER BY m.created_at DESC
				LIMIT $2
			) sub
			ORDER BY sub.created_at ASC
		`, groupID, limit)
		if err != nil {
			log.Printf("query group messages: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		items := make([]artwork.GroupMessage, 0)
		for rows.Next() {
			var m artwork.GroupMessage
			if err := rows.Scan(
				&m.ID, &m.GroupID, &m.UserID, &m.Username, &m.FirstName, &m.LastName, &m.Avatar, &m.Content, &m.CreatedAt,
			); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			items = append(items, m)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	})

	mux.HandleFunc("POST /api/groups/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
		userID, err := getUserID(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		groupID := r.PathValue("id")
		if !security.ValidateUUID(groupID) {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}

		var isMember bool
		if err := pool.QueryRow(r.Context(), `
			SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2)
		`, groupID, userID).Scan(&isMember); err != nil || !isMember {
			http.Error(w, "join group to send messages", http.StatusForbidden)
			return
		}

		var req struct {
			Content string `json:"content"`
		}
		if err := security.DecodeJSON(w, r, &req, 8192); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		content := truncateRunes(req.Content, maxGroupMessageRunes)
		if content == "" {
			http.Error(w, "message content is required", http.StatusBadRequest)
			return
		}

		var m artwork.GroupMessage
		err = pool.QueryRow(r.Context(), `
			INSERT INTO group_messages (group_id, user_id, content)
			VALUES ($1, $2, $3)
			RETURNING id, group_id, user_id, content, created_at
		`, groupID, userID, content).Scan(&m.ID, &m.GroupID, &m.UserID, &m.Content, &m.CreatedAt)
		if err != nil {
			log.Printf("insert group message: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		_ = pool.QueryRow(r.Context(), `
			SELECT username, COALESCE(first_name, ''), COALESCE(last_name, ''), COALESCE(avatar, '')
			FROM users WHERE id = $1
		`, userID).Scan(&m.Username, &m.FirstName, &m.LastName, &m.Avatar)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(m)
	})
}
