package credential

import "errors"

var ErrCredentialLocked = errors.New("credential locked")

var ErrNotFound = errors.New("credential not found")

var ErrDuplicate = errors.New("credential already exists")
