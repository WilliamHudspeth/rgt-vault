package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrKeyEpochChanged is returned by SetSecretChecked when SetSecretParams.
// ExpectKeyEpoch is set and the database's key_epoch is no longer that value:
// another process rotated keys after the caller loaded its DEK, so the
// ciphertext it holds is under a retired key and storing it would lose the
// secret (RGT-562). Nothing was written.
var ErrKeyEpochChanged = errors.New("store: key epoch changed since the caller loaded its key")

// checkKeyEpoch is called first inside SetSecretChecked's write transaction
// (so no rotation can commit between the check and the insert). expect 0
// means "do not check".
func (s *Store) checkKeyEpoch(ctx context.Context, tx *sql.Tx, expect int64) error {
	if expect == 0 {
		return nil
	}
	v, ok, err := s.readMeta(ctx, tx, "key_epoch")
	if err != nil {
		return err
	}
	if !ok {
		v = "1" // a vault that never rotated has no row yet: epoch 1
	}
	got, err := parseMetaInt("key_epoch", v)
	if err != nil {
		return err
	}
	if got != expect {
		return fmt.Errorf("%w (database %d, caller %d)", ErrKeyEpochChanged, got, expect)
	}
	return nil
}
