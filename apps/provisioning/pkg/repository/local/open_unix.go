//go:build unix

package local

import "syscall"

// openNonBlocking keeps open from waiting for a writer if a fifo replaces the file after it was stat'ed.
const openNonBlocking = syscall.O_NONBLOCK
