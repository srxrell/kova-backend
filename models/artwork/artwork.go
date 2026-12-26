package artwork

import "time"

type Artwork struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Title     string    `json:"title"`
	ImageURL  string    `json:"image_url"`
	Width     int       `json:"width"`
	Height    int       `json:"height"`
	CreatedAt time.Time `json:"created_at"`
}

type FeedArtwork struct {
	Artwork
	AuthorUsername string `json:"username"`
	AuthorAvatar   string `json:"avatar"`
	IsBookmarked   bool   `json:"is_bookmarked"`
}
