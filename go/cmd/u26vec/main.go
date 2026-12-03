// Command u26vec checks the official ultimate2026 test vectors (vectors/README.md).
//
//	u26vec [vectors-dir] [part,part,...]
//
// Parts: manifest, primitives, components, sig, kem, enc, nike, bundle, protect, hs.
// It prints one PASS/FAIL line per check and exits non-zero on any failure.
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	u26 "github.com/KarpelesLab/ultimate2026/go"
)

func main() {
	dir := "../vectors"
	var parts []string
	args := os.Args[1:]
	if len(args) > 0 {
		dir = args[0]
	}
	if len(args) > 1 {
		parts = strings.Split(args[1], ",")
	}
	if len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: u26vec [vectors-dir] [part,part,...]")
		os.Exit(2)
	}
	start := time.Now()
	pass, fail := u26.CheckVectors(dir, parts, os.Stdout)
	fmt.Printf("\n%d checks: %d passed, %d failed (%s)\n", pass+fail, pass, fail, time.Since(start).Round(time.Second))
	if fail > 0 || pass == 0 {
		os.Exit(1)
	}
}
