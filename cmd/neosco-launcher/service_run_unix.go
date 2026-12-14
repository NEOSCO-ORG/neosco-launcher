//go:build !windows

package main

import (
	"context"
	"io"
)

func runServiceCommand(ctx context.Context, dir, path string, out io.Writer) error {
	return serve(ctx, dir, path, out)
}
