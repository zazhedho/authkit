package user

import (
	"strings"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

func (s *Service) normalizeUsername(input string) (*string, error) {
	if input == "" {
		return nil, nil
	}
	name := strings.TrimSpace(input)
	for _, c := range name {
		if c > 127 {
			return nil, domainuser.ErrInvalidUsername
		}
	}
	name = strings.ToLower(name)
	if len(name) < 3 || len(name) > 30 || name[0] == '.' || name[len(name)-1] == '.' || strings.Contains(name, "..") {
		return nil, domainuser.ErrInvalidUsername
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' {
			return nil, domainuser.ErrInvalidUsername
		}
	}
	for _, reserved := range append([]string{"admin", "administrator", "root", "support", "system", "me", "api", "moderator", "auth", "security"}, s.ReservedUsernames...) {
		if name == strings.ToLower(strings.TrimSpace(reserved)) {
			return nil, domainuser.ErrInvalidUsername
		}
	}
	return &name, nil
}
