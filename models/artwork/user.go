package artwork

type User struct {
	ID               string `json:"id"`
	Username         string `json:"username"`
	FirstName        string `json:"firstname"`
	LastName         string `json:"lastname"`
	Avatar           string `json:"avatar"`
	IsPrivate        bool   `json:"isprivate"`
	BannerType       string `json:"banner_type"` // "color" или "image"
	BannerBackground string `json:"bannerbg"`    // hex (напр. "#7B61FF") или URL картинки
	Email            string `json:"-"`
	Password         string `json:"-"`
}

type UserProfile struct {
	User
	ArtworksCount  int `json:"artworks_count"`
	FollowersCount int `json:"followers_count"`
	FollowingCount int `json:"following_count"`
}
