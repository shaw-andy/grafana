//go:build ignore
// +build ignore

// Reads a password on stdin and prints its bcrypt hash for the Prometheus web config.
// Used by render-auth.sh so the password never appears on a command line.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(os.Stderr, "bcrypt_hash: no password on stdin")
		os.Exit(1)
	}
	secret := strings.TrimRight(line, "\r\n")
	if secret == "" {
		fmt.Fprintln(os.Stderr, "bcrypt_hash: empty password")
		os.Exit(1)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bcrypt_hash:", err)
		os.Exit(1)
	}
	fmt.Println(string(hash))
}
