package scan

// HoldsSession reports whether the service holds a session for the scan.
func (s *Service) HoldsSession(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[id]
	return ok
}
