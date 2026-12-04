//go:build unix

package egress

import "syscall"

// nonblock makes the open of a FIFO return at once instead of waiting for
// its other end, so openRegular gets to refuse it.
const nonblock = syscall.O_NONBLOCK
