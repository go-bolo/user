package security

import (
	"bufio"
	"embed"
	"errors"
	"strings"
	"unicode/utf8"
)

//go:embed common_passwords.txt
var commonPasswordFile embed.FS

var (
	ErrPasswordTooShort = errors.New("password must contain at least 12 characters")
	ErrPasswordTooLong  = errors.New("password must not exceed 72 bytes")
	ErrCommonPassword   = errors.New("password is too common or compromised")
	ErrInvalidPassword  = errors.New("password must be valid UTF-8")
)

var commonPasswords = loadCommonPasswords()

func loadCommonPasswords() map[string]struct{} {
	file, err := commonPasswordFile.Open("common_passwords.txt")
	if err != nil {
		panic(err)
	}
	defer file.Close()

	passwords := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		password := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if password != "" && !strings.HasPrefix(password, "#") {
			passwords[password] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
	return passwords
}

// ValidateNewPassword checks password creation/change input. It deliberately
// imposes no character-composition rules and does not alter the supplied value.
func ValidateNewPassword(password string) error {
	if !utf8.ValidString(password) {
		return ErrInvalidPassword
	}
	if utf8.RuneCountInString(password) < 12 {
		return ErrPasswordTooShort
	}
	if len([]byte(password)) > 72 {
		return ErrPasswordTooLong
	}
	if _, found := commonPasswords[strings.ToLower(password)]; found {
		return ErrCommonPassword
	}
	return nil
}
