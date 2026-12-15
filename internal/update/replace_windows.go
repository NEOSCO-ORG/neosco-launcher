//go:build windows

package update

import "os"

func replaceFile(source, target string) error {
	// Go uses MoveFileEx with replacement. Removing the installed image
	// first would leave no executable if the rename fails.
	return os.Rename(source, target)
}
