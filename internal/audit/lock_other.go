//go:build !unix && !windows

package audit

import "os"

// lockFile is a no-op on platforms without a file lock; the in-process mutex
// still serializes writers within a single ssha process.
func lockFile(*os.File) error { return nil }

func unlockFile(*os.File) error { return nil }
