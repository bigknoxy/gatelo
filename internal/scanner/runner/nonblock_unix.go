//go:build unix

package runner

import "syscall"

// openNonblock keeps an open of a file that was swapped for a FIFO from
// blocking.
const openNonblock = syscall.O_NONBLOCK
