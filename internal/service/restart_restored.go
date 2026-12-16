//go:build !linux

package service

// RestartRestored starts the restored launcher through the native manager.
func RestartRestored() error { return Restart() }
