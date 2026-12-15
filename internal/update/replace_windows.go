//go:build windows

package update

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func replaceFile(source, target string) error {
	// Windows can still deny replacement briefly after process exit.
	// Keep the installed image in place until the rename succeeds.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := os.Rename(source, target)
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}
