package ca

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// HasRootKeyFile tells if the default CA directory holds an encrypted root key.
// A server with no CA store keeps the key there.
func HasRootKeyFile() (bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return false, err
	}
	_, err = os.Stat(filepath.Join(home, ".agent-vault", defaultDirName, rootKeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
