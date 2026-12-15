package main

import "github.com/NEOSCO-ORG/neosco-launcher/internal/service"

func run() error {
	return service.Run(service.Name, unready)
}
