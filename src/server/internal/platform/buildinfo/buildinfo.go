// Package buildinfo holds what a release build stamps into the binary: its
// version, commit and build time.
//
// They are variables because the linker can only set a package-level string
// variable, by
//
//	-ldflags "-X outrider/internal/platform/buildinfo.Version=0.1.0"
//
// and likewise for Commit and BuildTime. Nothing in the program writes them.
package buildinfo

var (
	// Version is the release version from VERSION, "dev" in an unstamped build.
	Version = "dev"
	// Commit is the git commit the binary was built from, empty in an
	// unstamped build.
	Commit string
	// BuildTime is when the binary was built, as RFC 3339, empty in an
	// unstamped build.
	BuildTime string
)
