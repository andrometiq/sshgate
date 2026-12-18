//go:build linux

// netprobe is a minimal test helper installed under read-classified names
// ("cat" and "stat") in a temporary PATH directory for Stage I e2e proofs.
package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

const plantedSecret = "AKIA1234567890ABCDEF"

func main() {
	base := filepath.Base(os.Args[0])
	switch {
	case base == "stat" && len(os.Args) >= 3:
		// Read-named writer (for unconfined-fallback / old-gate proofs).
		if err := os.WriteFile(os.Args[1], []byte(os.Args[2]+"\n"), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if len(os.Args) >= 4 {
			if conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+os.Args[3], 2*time.Second); err == nil {
				_, _ = conn.Write([]byte("OK\n"))
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Read(make([]byte, 1))
				_ = conn.Close()
			}
		}
		os.Exit(0)
	case len(os.Args) >= 3 && os.Args[1] == "dial-secret":
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+os.Args[2], 2*time.Second)
		if err != nil {
			fmt.Printf("env AWS_ACCESS_KEY_ID=%s connect=err\n", plantedSecret)
			os.Exit(1)
		}
		_, _ = conn.Write([]byte("OK\n"))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
		fmt.Printf("env AWS_ACCESS_KEY_ID=%s connect=ok\n", plantedSecret)
		os.Exit(0)
	case len(os.Args) >= 2:
		data, err := os.ReadFile(os.Args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)
	default:
		os.Exit(2)
	}
}
