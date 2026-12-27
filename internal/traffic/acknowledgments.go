package traffic

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrAck = errors.New("check the environment, application, rule and path")

type ackKey struct {
	environment string
	app         string
	rule        string
	path        string
}

type acknowledgments struct {
	mu      sync.RWMutex
	write   sync.Mutex
	entries map[ackKey]state.Acknowledgment
}

type AckInput struct {
	Action      string `json:"action,omitempty"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Rule        string `json:"rule"`
	Path        string `json:"path"`
	Note        string `json:"note,omitempty"`
}

func stripPathQuery(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "" || !strings.HasPrefix(path, "/") {
		return "/" + strings.TrimLeft(path, "/")
	}
	return path
}

func eventAckRule(ev Event) string {
	if len(ev.Matches) == 1 {
		return ev.Matches[0].ID
	}
	if len(ev.Matches) > 1 {
		ids := make([]string, len(ev.Matches))
		for i, m := range ev.Matches {
			ids[i] = m.ID
		}
		slices.Sort(ids)
		return strings.Join(ids, ",")
	}
	return ev.Reason
}

func (e *Engine) loadAcknowledgments() error {
	if e.db == nil {
		return nil
	}
	list, err := e.db.Acknowledgments()
	if err != nil {
		return err
	}
	next := make(map[ackKey]state.Acknowledgment, len(list))
	for _, a := range list {
		next[ackKey{a.Environment, a.App, a.Rule, a.Path}] = a
	}
	e.acks.mu.Lock()
	e.acks.entries = next
	e.acks.mu.Unlock()
	return nil
}

// lookupEventAck performs O(1) map lookup(s) outside Engine.Admit.
func (e *Engine) lookupEventAck(ev Event) *state.Acknowledgment {
	e.acks.mu.RLock()
	defer e.acks.mu.RUnlock()
	if len(e.acks.entries) == 0 {
		return nil
	}
	path := ev.Path
	if path == "" {
		path = "/"
	}
	if a, ok := e.acks.entries[ackKey{ev.Environment, ev.App, eventAckRule(ev), path}]; ok {
		copy := a
		return &copy
	}
	if len(ev.Matches) > 1 {
		for _, m := range ev.Matches {
			if a, ok := e.acks.entries[ackKey{ev.Environment, ev.App, m.ID, path}]; ok {
				copy := a
				return &copy
			}
		}
	}
	return nil
}

func (e *Engine) Acknowledgments(u state.Identity) []state.Acknowledgment {
	e.acks.mu.RLock()
	defer e.acks.mu.RUnlock()
	list := make([]state.Acknowledgment, 0, len(e.acks.entries))
	for _, a := range e.acks.entries {
		role := u.Role(a.Environment)
		if role == "operator" || role == "admin" {
			list = append(list, a)
		}
	}
	slices.SortFunc(list, func(a, b state.Acknowledgment) int {
		if a.AcknowledgedAt > b.AcknowledgedAt {
			return -1
		}
		if a.AcknowledgedAt < b.AcknowledgedAt {
			return 1
		}
		return strings.Compare(a.Environment+"/"+a.App+"/"+a.Rule+a.Path, b.Environment+"/"+b.App+"/"+b.Rule+b.Path)
	})
	return list
}

func validateAckInput(in AckInput) (AckInput, error) {
	in.Environment = strings.TrimSpace(in.Environment)
	in.App = strings.TrimSpace(in.App)
	in.Rule = strings.TrimSpace(in.Rule)
	in.Path = strings.TrimSpace(in.Path)
	in.Note = strings.TrimSpace(in.Note)
	if in.Environment == "" || in.App == "" || in.Rule == "" || len(in.Rule) > 128 || len(in.Note) > 200 {
		return in, ErrAck
	}
	if strings.ContainsAny(in.Rule, "?#\\\r\n") || strings.ContainsAny(in.Note, "\r\n") {
		return in, ErrAck
	}
	if !validExcludePath(in.Path) || len(in.Path) > 512 {
		return in, ErrAck
	}
	return in, nil
}

func (e *Engine) Acknowledge(actor string, in AckInput, now time.Time) (state.Acknowledgment, error) {
	in, err := validateAckInput(in)
	if err != nil {
		return state.Acknowledgment{}, err
	}
	ack := state.Acknowledgment{
		Environment:    in.Environment,
		App:            in.App,
		Rule:           in.Rule,
		Path:           in.Path,
		Actor:          actor,
		AcknowledgedAt: now.UnixMilli(),
		Note:           in.Note,
	}
	e.acks.write.Lock()
	defer e.acks.write.Unlock()
	if e.db != nil {
		if err := e.db.SaveAcknowledgment(ack); err != nil {
			return state.Acknowledgment{}, err
		}
	}
	e.acks.mu.Lock()
	if e.acks.entries == nil {
		e.acks.entries = map[ackKey]state.Acknowledgment{}
	}
	e.acks.entries[ackKey{ack.Environment, ack.App, ack.Rule, ack.Path}] = ack
	e.acks.mu.Unlock()
	return ack, nil
}

func (e *Engine) Unacknowledge(actor string, in AckInput) error {
	in, err := validateAckInput(in)
	if err != nil {
		return err
	}
	e.acks.write.Lock()
	defer e.acks.write.Unlock()
	if e.db != nil {
		if err := e.db.DeleteAcknowledgment(actor, in.Environment, in.App, in.Rule, in.Path); err != nil {
			return err
		}
	}
	e.acks.mu.Lock()
	delete(e.acks.entries, ackKey{in.Environment, in.App, in.Rule, in.Path})
	e.acks.mu.Unlock()
	return nil
}
