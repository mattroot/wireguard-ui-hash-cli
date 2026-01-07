package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func HashPassword(plaintext string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(plaintext), 14)
	if err != nil {
		return "", fmt.Errorf("cannot hash password: %w", err)
	}
	return base64.StdEncoding.EncodeToString(bytes), nil
}

func VerifyHash(base64Hash string, plaintext string) (bool, error) {
	hash, err := base64.StdEncoding.DecodeString(base64Hash)
	if err != nil {
		return false, fmt.Errorf("cannot decode base64 hash: %w", err)
	}
	err = bcrypt.CompareHashAndPassword(hash, []byte(plaintext))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot verify password: %w", err)
	}
	return true, nil
}

func usage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  %s hash <password>               # outputs base64 bcrypt hash\n", os.Args[0])
	fmt.Fprintf(os.Stderr, "  %s hash                          # read password from stdin\n", os.Args[0])
	fmt.Fprintf(os.Stderr, "  %s verify <base64hash> <password> # exits 0 if match, 1 if not\n", os.Args[0])
}

func readStdin() (string, error) {
	data, err := os.ReadFile("/dev/stdin")
	if err != nil {
		return "", err
	}
	// Trim trailing newlines to make piping more convenient
	return strings.TrimRight(string(data), "\r\n"), nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	switch cmd {
	case "hash":
		var pwd string
		if len(os.Args) >= 3 {
			pwd = os.Args[2]
		} else {
			var err error
			pwd, err = readStdin()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error reading password from stdin: %v\n", err)
				os.Exit(2)
			}
			if pwd == "" {
				fmt.Fprintln(os.Stderr, "no password provided")
				os.Exit(2)
			}
		}
		h, err := HashPassword(pwd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Println(h)
	case "verify":
		if len(os.Args) < 4 {
			usage()
			os.Exit(2)
		}
		base64Hash := os.Args[2]
		pwd := os.Args[3]
		ok, err := VerifyHash(base64Hash, pwd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(2)
		}
		if ok {
			fmt.Println("OK")
			os.Exit(0)
		}
		fmt.Println("FAIL")
		os.Exit(1)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
}
