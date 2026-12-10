package credential

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
)

type Repository struct{ db *gorm.DB }

var errCredentialOperation = errors.New("credential database operation failed")

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db.Session(&gorm.Session{Logger: logger.Discard})}
}

func (r *Repository) Create(ctx context.Context, item *domaincredential.Credential) error {
	if item.ID == "" {
		item.ID = uuid.NewString()
	}
	config := string(item.Config)
	if config == "" {
		config = "{}"
	}
	if err := r.db.WithContext(ctx).Exec(`INSERT INTO user_credentials (id, user_id, type, identifier, config, name, confirmed_at, last_used_at) VALUES (?, ?, ?, ?, CAST(? AS jsonb), ?, ?, ?)`, item.ID, item.UserID, item.Type, item.Identifier, config, item.Name, item.ConfirmedAt, item.LastUsedAt).Error; err != nil {
		return errCredentialOperation
	}
	return nil
}

func (r *Repository) ListByUser(ctx context.Context, userID string) ([]domaincredential.Credential, error) {
	var items []domaincredential.Credential
	result := r.db.WithContext(ctx).Raw(`SELECT * FROM user_credentials WHERE user_id = ? ORDER BY created_at, id`, userID).Scan(&items)
	if result.Error != nil {
		return nil, errCredentialOperation
	}
	return items, nil
}

func (r *Repository) GetByIdentifier(ctx context.Context, kind, identifier string) (domaincredential.Credential, error) {
	var item domaincredential.Credential
	if identifier == "" {
		return item, gorm.ErrRecordNotFound
	}
	result := r.db.WithContext(ctx).Raw(`SELECT * FROM user_credentials WHERE type = ? AND identifier = ?`, kind, identifier).Scan(&item)
	if result.Error != nil {
		return item, errCredentialOperation
	}
	if result.RowsAffected == 0 {
		return item, gorm.ErrRecordNotFound
	}
	return item, nil
}

func (r *Repository) Delete(ctx context.Context, id string) error {
	if r.db.WithContext(ctx).Exec(`DELETE FROM user_credentials WHERE id = ?`, id).Error != nil {
		return errCredentialOperation
	}
	return nil
}

func (r *Repository) DeleteByUser(ctx context.Context, userID string) error {
	if r.db.WithContext(ctx).Exec(`DELETE FROM user_credentials WHERE user_id = ?`, userID).Error != nil {
		return errCredentialOperation
	}
	return nil
}

func (r *Repository) RecordFailure(ctx context.Context, id string) (int, *time.Time, error) {
	var state struct {
		FailedAttempts int
		LockedUntil    *time.Time
	}
	result := r.db.WithContext(ctx).Raw(`UPDATE user_credentials SET failed_attempts = failed_attempts + 1,
		locked_until = CURRENT_TIMESTAMP + (LEAST(POWER(2, LEAST(failed_attempts, 11)), 3600) * INTERVAL '1 second')
		WHERE id = ? AND (locked_until IS NULL OR locked_until <= CURRENT_TIMESTAMP)
		RETURNING failed_attempts, locked_until`, id).Scan(&state)
	if result.Error != nil {
		return 0, nil, errCredentialOperation
	}
	if result.RowsAffected == 0 {
		return 0, nil, r.lockedOrNotFound(ctx, id)
	}
	return state.FailedAttempts, state.LockedUntil, nil
}

func (r *Repository) ResetAttempts(ctx context.Context, id string) error {
	var row struct{ ID string }
	result := r.db.WithContext(ctx).Raw(`UPDATE user_credentials SET failed_attempts = 0, locked_until = NULL
		WHERE id = ? AND (locked_until IS NULL OR locked_until <= CURRENT_TIMESTAMP) RETURNING id`, id).Scan(&row)
	if result.Error != nil {
		return errCredentialOperation
	}
	if result.RowsAffected == 0 {
		return r.lockedOrNotFound(ctx, id)
	}
	return nil
}

func (r *Repository) lockedOrNotFound(ctx context.Context, id string) error {
	var row struct{ ID string }
	result := r.db.WithContext(ctx).Raw(`SELECT id FROM user_credentials WHERE id = ?`, id).Scan(&row)
	if result.Error != nil {
		return errCredentialOperation
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return domaincredential.ErrCredentialLocked
}

func (r *Repository) AdvanceStep(ctx context.Context, id string, step int64) (bool, error) {
	var row struct{ ID string }
	result := r.db.WithContext(ctx).Raw(`UPDATE user_credentials SET last_used_step = ?, last_used_at = CURRENT_TIMESTAMP
		WHERE id = ? AND last_used_step < ? AND (locked_until IS NULL OR locked_until <= CURRENT_TIMESTAMP) RETURNING id`, step, id, step).Scan(&row)
	if result.Error != nil {
		return false, errCredentialOperation
	}
	if result.RowsAffected == 0 {
		return false, nil
	}
	return true, nil
}
