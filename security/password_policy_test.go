package security_test

import (
	"strings"
	"testing"

	"github.com/go-bolo/user/security"
	"github.com/stretchr/testify/require"
)

func TestValidateNewPasswordBoundariesAndCommonList(t *testing.T) {
	require.ErrorIs(t, security.ValidateNewPassword("calmriver12"), security.ErrPasswordTooShort)
	require.NoError(t, security.ValidateNewPassword("calmriver123"))
	require.NoError(t, security.ValidateNewPassword("a calm green meadow"), "passphrases are allowed without composition rules")
	require.ErrorIs(t, security.ValidateNewPassword(strings.ToUpper("password1234")), security.ErrCommonPassword)
	require.NoError(t, security.ValidateNewPassword(strings.Repeat("a", 72)))
	require.ErrorIs(t, security.ValidateNewPassword(strings.Repeat("a", 73)), security.ErrPasswordTooLong)
	require.NoError(t, security.ValidateNewPassword(strings.Repeat("é", 24)), "length is counted in characters and bcrypt bytes")
	require.ErrorIs(t, security.ValidateNewPassword(strings.Repeat("é", 37)), security.ErrPasswordTooLong)
	require.ErrorIs(t, security.ValidateNewPassword(string([]byte{0xff})+"01234567890"), security.ErrInvalidPassword)
}
