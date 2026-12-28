package ca

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// RootKeyFile returns the path of the encrypted root key in the default CA
// directory, or "" if there is no such file. A server with no CA store keeps the
// key there. With no home directory, the server cannot use such a file.
func RootKeyFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", nil //nolint:nilerr // no home directory, so no CA directory
	}
	path := filepath.Join(home, ".agent-vault", defaultDirName, rootKeyFile)
	_, err = os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return path, err
}
