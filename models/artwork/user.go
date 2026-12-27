package artwork

type User struct {
	ID               string `json:"id"`
	Username         string `json:"username"`
	FirstName        string `json:"firstname"`
	LastName         string `json:"lastname"`
	Bio              string `json:"bio"`
	Avatar           string `json:"avatar"`
	IsPrivate        bool   `json:"isprivate"`
	BannerType       string `json:"banner_type"`
	BannerBackground string `json:"bannerbg"`
	AvatarPosition   string `json:"avatar_position"`
	Email            string `json:"-"`
	Password         string `json:"-"`
}

type UserProfile struct {
	User
	ArtworksCount  int  `json:"artworks_count"`
	FollowersCount int  `json:"followers_count"`
	FollowingCount int  `json:"following_count"`
	IsFollowing    bool `json:"is_following"`
}
