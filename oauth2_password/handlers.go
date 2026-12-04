package user_oauth2_password

import (
	"errors"
	"fmt"
	"net/http"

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

	identifier := security.NormalizeLoginIdentifier(body.Email)
	allowed, err := throttle.CanLogin(identifier, c)
	if err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	if !allowed {
		return invalidOAuth2Credentials(c)
	}

	valid, err := ValidUsernamePassword(body.Email, body.Password)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return recordOAuth2LoginFailure(c, throttle, identifier)
		}

		logrus.WithFields(logrus.Fields{
			"error": fmt.Sprintf("%+v\n", err),
		}).Error("Unknow error", err)
		return err
	}

	if !valid {
		return recordOAuth2LoginFailure(c, throttle, identifier)
	}

	// create oauth2Tokens

	var userRecord user_models.UserModel

	err = user_models.UserFindOneByUsername(body.Email, &userRecord)
	if err != nil {
		return err
	}

	// Mesma semântica do handler do mm (consumidor da rota): inativo/bloqueado
	// não recebe par de tokens, mesmo com senha válida.
	if !userRecord.Active {
		result := oauth2PasswordJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "warning",
			Message: "Conta não ativada. Por favor, verifique seu email para ativar sua conta.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	if userRecord.Blocked {
		result := oauth2PasswordJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "danger",
			Message: "Conta bloqueada. Entre em contato com o suporte.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	data, err := Oauth2GenerateAndSaveToken(ctx, &userRecord)
	if err != nil {
		return err
	}
	if err := throttle.OnLoginSuccess(identifier, c); err != nil {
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

func recordOAuth2LoginFailure(c echo.Context, throttle *security.LoginThrottle, identifier string) error {
	if err := throttle.OnLoginFail(identifier, c); err != nil {
		return &bolo.HTTPError{Code: http.StatusServiceUnavailable, Message: "Authentication temporarily unavailable", Internal: err}
	}
	return invalidOAuth2Credentials(c)
}

func invalidOAuth2Credentials(c echo.Context) error {
	result := oauth2PasswordJSONResponseError{}
	result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
		Status:  "danger",
		Message: "Email ou senha incorretos.",
	})
	return c.JSON(http.StatusBadRequest, &result)
}
