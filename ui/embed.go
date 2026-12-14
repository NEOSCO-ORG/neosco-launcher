// Package ui embeds the production build. Run npm run build before compiling Go.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed dist
var bundle embed.FS

func Assets() fs.FS {
	assets, err := fs.Sub(bundle, "dist")
	if err != nil {
		panic(err)
	}
	return assets
}
