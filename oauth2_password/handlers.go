package user_oauth2_password

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-bolo/bolo"
	user_models "github.com/go-bolo/user/models"
	"github.com/go-bolo/user/security"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type oauth2PasswordRequestBody struct {
	Email     string `json:"email" validate:"required"`
	Password  string `json:"password" validate:"required"`
	GrantType string `json:"grant_type"`
}

type oauth2PasswordJSONResponse struct {
	AccessToken  *string                `json:"access_token"`
	RefreshToken *string                `json:"refresh_token"`
	ExpiresIn    *int64                 `json:"expires_in"`
	User         *user_models.UserModel `json:"user"`
}

type oauth2PasswordJSONResponseError struct {
	bolo.BaseErrorResponse
	RetryAfterSeconds int64 `json:"retry_after_seconds,omitempty"`
}

func AuthenticationOauth2PasswordHandler(c echo.Context) error {
	ctx := c.(*bolo.RequestContext)
	plugin, ok := ctx.App.GetPlugin("AuthOauth2Password").(*Oauth2PasswordPlugin)
	if !ok || plugin.LoginThrottle == nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: security.ErrThrottleUnavailable}
	}
	return authenticationOauth2PasswordHandler(c, plugin.LoginThrottle)
}

func authenticationOauth2PasswordHandler(c echo.Context, throttle *security.LoginThrottle) error {
	var body oauth2PasswordRequestBody
	ctx := c.(*bolo.RequestContext)

	if err := c.Bind(&body); err != nil {
		return c.NoContent(http.StatusNotFound)
	}

	if err := c.Validate(&body); err != nil {
		return err
	}

	identifier, err := user_models.LoginThrottleIdentifier(body.Email)
	if err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	attempt, err := throttle.BeginLogin(identifier, c)
	if err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	if !attempt.Allowed {
		return invalidOAuth2Credentials(c, attempt.RetryAfter, attempt.Locked)
	}

	valid, err := ValidUsernamePassword(body.Email, body.Password)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return recordOAuth2LoginFailure(c, throttle, identifier, attempt.ReservationID)
		}

		logrus.WithFields(logrus.Fields{
			"error": fmt.Sprintf("%+v\n", err),
		}).Error("Unknow error", err)
		if cancelErr := throttle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: cancelErr}
		}
		return err
	}

	if !valid {
		return recordOAuth2LoginFailure(c, throttle, identifier, attempt.ReservationID)
	}

	// create oauth2Tokens

	var userRecord user_models.UserModel

	err = user_models.UserFindOneByUsername(body.Email, &userRecord)
	if err != nil {
		if cancelErr := throttle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: cancelErr}
		}
		return err
	}

	// Mesma semântica do handler do mm (consumidor da rota): inativo/bloqueado
	// não recebe par de tokens, mesmo com senha válida.
	if !userRecord.Active {
		if err := throttle.CancelLoginAttempt(identifier, c, attempt.ReservationID); err != nil {
			return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
		}
		result := oauth2PasswordJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "warning",
			Message: "Conta não ativada. Por favor, verifique seu email para ativar sua conta.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	if userRecord.Blocked {
		if err := throttle.CancelLoginAttempt(identifier, c, attempt.ReservationID); err != nil {
			return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
		}
		result := oauth2PasswordJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "danger",
			Message: "Conta bloqueada. Entre em contato com o suporte.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	data, err := Oauth2GenerateAndSaveToken(ctx, &userRecord)
	if err != nil {
		if cancelErr := throttle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: cancelErr}
		}
		return err
	}
	if err := throttle.CompleteLoginSuccess(identifier, c, attempt.ReservationID); err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}

	resp := oauth2PasswordJSONResponse{
		AccessToken:  &data.AccessToken,
		RefreshToken: &data.RefreshToken,
		ExpiresIn:    &data.ExpiresIn,
		User:         &userRecord,
	}

	return c.JSON(200, &resp)
}

func recordOAuth2LoginFailure(c echo.Context, throttle *security.LoginThrottle, identifier, reservationID string) error {
	if err := throttle.RecordLoginFailure(identifier, c, reservationID); err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	remaining, err := throttle.WaitTimeRemaining(identifier, c)
	if err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	return invalidOAuth2Credentials(c, remaining, remaining > 0)
}

func invalidOAuth2Credentials(c echo.Context, remaining time.Duration, locked bool) error {
	result := oauth2PasswordJSONResponseError{}
	message := "Email ou senha incorretos."
	if remaining > 0 {
		result.RetryAfterSeconds = int64((remaining + time.Second - 1) / time.Second)
		c.Response().Header().Set("Retry-After", fmt.Sprint(result.RetryAfterSeconds))
		if locked {
			message = fmt.Sprintf("Email ou senha incorretos. Aguarde %d segundos para tentar novamente ou redefina sua senha.", result.RetryAfterSeconds)
		} else {
			message = fmt.Sprintf("Uma tentativa de login está sendo verificada. Tente novamente em %d segundo(s).", result.RetryAfterSeconds)
		}
	}
	result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
		Status:  "danger",
		Message: message,
	})
	return c.JSON(http.StatusBadRequest, &result)
}
