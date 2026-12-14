//go:build !unix

package poolserver

import "io"

// TokenCommand requires Unix configuration file ownership checks.
func TokenCommand(_, _, _ string, _ io.Writer) error {
	return errUnixFileOwnership
}
