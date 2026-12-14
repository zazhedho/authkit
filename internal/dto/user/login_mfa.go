package user

type LoginMFA struct {
	MFAToken   string `json:"mfa_token" binding:"required"`
	Code       string `json:"code"`
	BackupCode string `json:"backup_code"`
}
