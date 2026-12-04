package scan

import "context"

// HoldsSession reports whether the service holds a session for the scan.
func (s *Service) HoldsSession(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[id]
	return ok
}

// RunPicked runs sc as the worker does once it has settled the cancels and
// picked sc from the queue, so a test can put a cancel in between.
func (s *Service) RunPicked(ctx context.Context, sc Scan) {
	headers, _, _ := s.sessionOf(sc.ID)
	s.run(ctx, sc, headers)
}

// Span is span, which writes a run's deadline grace and stall timeout.
var Span = span
