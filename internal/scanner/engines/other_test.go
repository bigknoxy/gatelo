//go:build !unix

package engines

func runtimeIsWindows() bool { return true }
