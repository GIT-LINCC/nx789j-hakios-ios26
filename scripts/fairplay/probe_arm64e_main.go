// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/DrWhax/unfairplay/internal/recovery"
)

func main() {
	sinfPath := flag.String("sinf", "", "Path to any .sinf from the same Apple ID")
	sidbPath := flag.String("sidb", "", "Path to arm64e SC Info.sidb")
	macHex := flag.String("mac", "", "12-hex-char MAC address used during arm64e relay (e.g. aabbccddeeff)")
	credOut := flag.String("out", "credential.bin", "Output path for 16-byte credential (0600)")
	flag.Parse()

	if *sinfPath == "" || *sidbPath == "" || *macHex == "" {
		fmt.Fprintln(os.Stderr, "Usage: probe_arm64e --sinf <app.sinf> --sidb <SC Info.sidb> --mac <12hex> [--out credential.bin]")
		os.Exit(2)
	}
	cleanMac := strings.ReplaceAll(strings.TrimSpace(*macHex), ":", "")
	hw, err := hex.DecodeString(cleanMac)
	if err != nil || len(hw) != 6 {
		fmt.Fprintf(os.Stderr, "invalid --mac %q: expect 6 bytes hex\n", *macHex)
		os.Exit(2)
	}
	if err := recovery.ProbeArm64eSIDB(*sinfPath, *sidbPath, *credOut, hw); err != nil {
		fmt.Fprintf(os.Stderr, "ProbeArm64eSIDB failed: %v\n", err)
		os.Exit(1)
	}
}
