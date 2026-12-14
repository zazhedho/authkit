package user

import "context"

type PasswordChecker interface {
	Check(context.Context, string) (bool, error)
}

type PasswordPolicy struct {
	MinLength          int
	MaxLength          int
	RequireComposition *bool
	DenyPersonalInfo   *bool
	DenySequences      *bool
	MaxRepeatedDigits  *int
	BreachCheck        *bool
	BreachFailClosed   bool
	Checker            PasswordChecker
}
