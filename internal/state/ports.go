package state

import (
	"errors"
	"fmt"
	"os"
	"strconv"
)

// PortPlan is fixed for the lifetime of a data directory. The inclusive
// range reserves block zero for management and any incomplete tail for growth.
type PortPlan struct{ First, Last, Size int }

func DefaultPortPlan() PortPlan           { return PortPlan{FirstPort, 29999, BlockSize} }
func (s *Store) Ports() PortPlan          { return s.ports }
func (p PortPlan) Reserved(port int) bool { return p.First <= port && port <= p.Last }
func (p PortPlan) ProcessPort(port int) bool {
	return port >= p.First+p.Size && port < p.First+((p.Last-p.First+1)/p.Size)*p.Size
}
func (p PortPlan) blockStart(port int) bool {
	return p.ProcessPort(port) && (port-p.First)%p.Size == 0
}

func seedPorts(seed string) (PortPlan, int, error) {
	p := DefaultPortPlan()
	for _, setting := range []struct {
		name string
		dest *int
	}{
		{"NEOSCO_PORT_START", &p.First}, {"NEOSCO_PORT_END", &p.Last}, {"NEOSCO_BLOCK_SIZE", &p.Size},
	} {
		if raw := os.Getenv(setting.name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 65535 {
				return p, 0, fmt.Errorf("invalid %s", setting.name)
			}
			*setting.dest = n
		}
	}
	if p.First < 1024 || p.Last-p.First+1 < 2*p.Size {
		return p, 0, errors.New("launcher port range must be within 1024–65535 and fit at least two full blocks")
	}
	port := p.First
	if seed != "" {
		n, err := strconv.Atoi(seed)
		if err != nil || n < p.First || n >= p.First+p.Size {
			return p, 0, fmt.Errorf("NEOSCO_ADMIN_PORT must be within %d–%d", p.First, p.First+p.Size-1)
		}
		port = n
	}
	return p, port, nil
}
