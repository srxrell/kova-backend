package artwork

import "time"

type Artwork struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id"`
	Title          string    `json:"title"`
	Description    string    `json:"description"`
	ImageURL       string    `json:"image_url"`
	Width          int       `json:"width"`
	Height         int       `json:"height"`
	Tags           []string  `json:"tags"`
	ExternalLink   string    `json:"external_link"`
	AllowComments  bool      `json:"allow_comments"`
	IsAISlopMarked bool      `json:"is_ai_slop_marked"`
	GroupID        *string   `json:"group_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

type FeedArtwork struct {
	Artwork
	AuthorID             string `json:"author_id"`
	AuthorUsername       string `json:"username"`
	AuthorFirstName      string `json:"firstname"`
	AuthorLastName       string `json:"lastname"`
	AuthorAvatar         string `json:"avatar"`
	AuthorIsAISlopMarked bool   `json:"author_is_ai_slop_marked"`
	LikesCount           int    `json:"likes_count"`
	CommentsCount        int    `json:"comments_count"`
	IsLiked              bool   `json:"is_liked"`
	IsBookmarked         bool   `json:"is_bookmarked"`
}

type Comment struct {
	ID        string    `json:"id"`
	ArtworkID string    `json:"artwork_id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	FirstName string    `json:"firstname"`
	LastName  string    `json:"lastname"`
	Avatar    string    `json:"avatar"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

type Notification struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	ActorID     string    `json:"actor_id"`
	Username    string    `json:"username"`
	FirstName   string    `json:"firstname"`
	LastName    string    `json:"lastname"`
	Avatar      string    `json:"avatar"`
	ArtworkID   string    `json:"artwork_id"`
	ArtworkTitle string   `json:"artwork_title"`
	ArtworkURL  string    `json:"artwork_url"`
	Text        string    `json:"text"`
	IsRead      bool      `json:"is_read"`
	CreatedAt   time.Time `json:"created_at"`
}
