package apikey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/alpkeskin/rota/core/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const Prefix = "rota_fetch_"
const secretSize = 32

type Key struct {
	ID        uuid.UUID  `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}

type Store struct {
	db *database.DB
}

func NewStore(db *database.DB) *Store {
	return &Store{db: db}
}

func (s *Store) Create(ctx context.Context, name string) (Key, string, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return Key{}, "", err
	}
	var secret [secretSize]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return Key{}, "", err
	}
	digest := sha256.Sum256(secret[:])
	key := Key{ID: id, Name: name}
	err = s.db.Pool.QueryRow(ctx, `INSERT INTO api_keys (id, name, secret_hash)
		VALUES ($1, $2, $3) RETURNING created_at`, id, name, digest[:]).Scan(&key.CreatedAt)
	if err != nil {
		return Key{}, "", err
	}
	token := Prefix + id.String() + "." + base64.RawURLEncoding.EncodeToString(secret[:])
	return key, token, nil
}

func (s *Store) Authenticate(ctx context.Context, token string) (bool, error) {
	value, ok := strings.CutPrefix(token, Prefix)
	if !ok {
		return false, nil
	}
	idText, encoded, ok := strings.Cut(value, ".")
	if !ok || len(encoded) != base64.RawURLEncoding.EncodedLen(secretSize) {
		return false, nil
	}
	id, err := uuid.Parse(idText)
	if err != nil || id.String() != idText {
		return false, nil
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(secret) != secretSize {
		return false, nil
	}
	var stored []byte
	err = s.db.Pool.QueryRow(ctx, `SELECT secret_hash FROM api_keys
		WHERE id = $1 AND revoked_at IS NULL`, id).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(secret)
	return subtle.ConstantTimeCompare(digest[:], stored) == 1, nil
}

func (s *Store) List(ctx context.Context) ([]Key, error) {
	rows, err := s.db.Pool.Query(ctx, `SELECT id, name, created_at, revoked_at
		FROM api_keys ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]Key, 0)
	for rows.Next() {
		var key Key
		if err := rows.Scan(&key.ID, &key.Name, &key.CreatedAt, &key.RevokedAt); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (s *Store) Revoke(ctx context.Context, id uuid.UUID) (bool, error) {
	result, err := s.db.Pool.Exec(ctx, `UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now())
		WHERE id = $1`, id)
	return result.RowsAffected() != 0, err
}
