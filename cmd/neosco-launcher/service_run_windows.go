//go:build windows

package main

import (
	"context"
	"errors"
	"io"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	"golang.org/x/sys/windows/svc"
)

func runServiceCommand(ctx context.Context, dir, path string, out io.Writer) error {
	running, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !running {
		return errors.New("service run must be started by the Windows Service Control Manager")
	}
	return service.Run(service.Name, func(runCtx context.Context) error {
		return serve(runCtx, dir, path, out)
	})
}
