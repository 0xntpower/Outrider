package feroxbuster

// NewWithWordlists returns the adapter with its wordlists in dir, for the
// tests to give Check wordlists of their own.
func NewWithWordlists(dir string) Adapter {
	return Adapter{wordlists: dir}
}
