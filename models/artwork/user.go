package artwork

type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	FirstName string `json:"firstname"`
	LastName string `json:"lastname"`
	Avatar string `json:"avatar"`
	IsPrivate bool `json:"isprivate"`
	BannerBackground string `json:"bannerbg"`
	Email string `json:"-"`
	Password string `json:"-"`
}