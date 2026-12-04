//go:build !unix

package egress

// nonblock is zero outside unix. Outrider runs on Linux, and elsewhere the
// package only has to build. openRegular still refuses a file that is not
// regular.
const nonblock = 0
