//go:build !linux && !darwin && !windows

package service

import "context"

func unsupported() (Status, error) { return Status{Name: Name}, ErrUnsupported }

func Install(Options) (Status, error) { return unsupported() }
func Uninstall() error                { return ErrUnsupported }
func Query() (Status, error)          { return unsupported() }
func Start() error                    { return ErrUnsupported }
func Stop() error                     { return ErrUnsupported }
func Restart() error                  { return ErrUnsupported }
func Run(string, func(context.Context) error) error {
	return ErrUnsupported
}

func PlatformManager() string { return "" }
