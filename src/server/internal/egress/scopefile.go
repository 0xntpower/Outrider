package egress

// ScopeFile is the server's side of egress's two files: the scope file at
// Path, which it publishes and clears, and the refusal logs in LogDir, which
// it reads. WriteScope writes through one fixed temporary name, so Publish and
// Clear take one caller at a time, the scan worker. Refusals may run beside
// them.
type ScopeFile struct {
	Path   string
	LogDir string
}

// Publish writes s as the scope egress admits, as WriteScope does.
func (f ScopeFile) Publish(s Scope) error {
	return WriteScope(f.Path, s)
}

// Clear removes the scope, so egress refuses everything, as ClearScope does.
func (f ScopeFile) Clear() error {
	return ClearScope(f.Path)
}

// Refusals reads what egress refused during the scan, as ReadRefusals does.
func (f ScopeFile) Refusals(scanID int64) ([]Refusal, error) {
	return ReadRefusals(f.LogDir, scanID)
}
