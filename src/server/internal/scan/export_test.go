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

// Begin begins sc as the worker does once it has marked sc running, and
// returns the isolation nonce the running scan keeps.
func (s *Service) Begin(ctx context.Context, sc Scan) (isolation string, err error) {
	r := &running{scan: sc}
	err = s.begin(ctx, r, nil)
	return r.isolation, err
}

// Span is span, which writes a run's deadline grace and stall timeout.
var Span = span

// ErrStopping is errStopping, what the worker's steps give once its context
// has ended.
var ErrStopping = errStopping
