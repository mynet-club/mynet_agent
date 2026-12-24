package embedded

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
)

// SharedState is sampled before resolving credentials and checked again
// before publication. Passive hosts can still explicitly request a sync.
type SharedState struct {
	Epoch   string
	Passive bool
}

func ReadEpoch(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	} // pre-migration
	if err != nil {
		return "", err
	}
	if len(data) != 32 {
		return "", ErrInactive
	}
	if _, err := hex.DecodeString(string(data)); err != nil {
		return "", ErrInactive
	}
	return string(data), nil
}

// ChangeEpoch requires the caller's projection lock. Even a failed mutation
// can change files. A crash leaves a fence until the next explicit mutation.
func ChangeEpoch(path string, change func() error) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	if err := bundle.WriteAtomic(path, []byte("changing"), 0600); err != nil {
		return err
	}
	err := change()
	return errors.Join(err, bundle.WriteAtomic(path, []byte(hex.EncodeToString(nonce[:])), 0600))
}
