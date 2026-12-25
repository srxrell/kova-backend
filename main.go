package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
	"backend/models/artwork"
)

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	mux.HandleFunc("GET /api/artworks", func(w http.ResponseWriter, r *http.Request) {
		// Пока заглушка, потом здесь будет запрос в PostgreSQL
		artworks := []artwork.Artwork{
			{
				ID:       "1",
				Title:    "Cyber City Sketch",
				ImageURL: "https://example.com/art1.webp",
				Width:    1200,
				Height:   1600,
			},
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(artworks)
	})

	server := &http.Server{
		Addr:         ":8080",
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Println("Server listening on http://localhost:8080")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}
