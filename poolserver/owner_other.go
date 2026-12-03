//go:build !unix

package poolserver

import (
	"errors"
	"os"
)

var errUnixFileOwnership = errors.New("pool-server requires Unix file ownership checks")

func checkRootOwner(os.FileInfo) error {
	return errUnixFileOwnership
}
