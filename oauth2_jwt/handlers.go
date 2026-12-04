package user_oauth2_jwt

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-bolo/bolo"
	user_models "github.com/go-bolo/user/models"
	user_oauth2_password "github.com/go-bolo/user/oauth2_password"
	"github.com/go-bolo/user/security"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

type oauth2PasswordRequestBody struct {
	Email     string `json:"email" validate:"required"`
	Password  string `json:"password" validate:"required"`
	GrantType string `json:"grant_type"`
}

type authenticationJWTJSONResponse struct {
	AccessToken  *string                `json:"access_token"`
	RefreshToken *string                `json:"refresh_token"`
	ExpiresIn    *int64                 `json:"expires_in"`
	User         *user_models.UserModel `json:"user"`
}

type authenticationJWTJSONResponseError struct {
	bolo.BaseErrorResponse
	RetryAfterSeconds int64 `json:"retry_after_seconds,omitempty"`
}

// loginActivityHook é o callback de PluginCfgs.OnLoginActivity (paridade
// com os handlers do consumidor; o mm registra atividade de login).
var loginActivityHook func(userID uint64) error

// registerLoginActivity dispara o hook de atividade de login; falha só
// loga, nunca derruba o login/refresh.
func registerLoginActivity(userID uint64) {
	if loginActivityHook == nil {
		return
	}

	if err := loginActivityHook(userID); err != nil {
		logrus.WithFields(logrus.Fields{
			"error":  err,
			"userID": userID,
		}).Error("Falha ao registrar a atividade de login do usuário")
	}
}

// AuthenticationJWTHandler emite o par no formato JWT: access
// stateless + refresh opaco rotativo. Mesmo contrato de corpo/resposta do
// grant-password (incluindo as mensagens de inativo/bloqueado) — o
// frontend troca de endpoint sem nenhuma outra mudança.
func AuthenticationJWTHandler(c echo.Context) error {
	var body oauth2PasswordRequestBody
	ctx := c.(*bolo.RequestContext)
	plugin, ok := ctx.App.GetPlugin("AuthOauth2JWT").(*Oauth2JWTPlugin)
	if !ok || plugin.LoginThrottle == nil {
		return throttleUnavailableError(security.ErrThrottleUnavailable)
	}

	if err := c.Bind(&body); err != nil {
		return c.NoContent(http.StatusNotFound)
	}

	if err := c.Validate(&body); err != nil {
		return err
	}

	identifier, err := user_models.LoginThrottleIdentifier(body.Email)
	if err != nil {
		return throttleUnavailableError(err)
	}
	attempt, err := plugin.LoginThrottle.BeginLogin(identifier, c)
	if err != nil {
		return throttleUnavailableError(err)
	}
	if !attempt.Allowed {
		return invalidJWTLogin(c, attempt.RetryAfter, attempt.Locked)
	}

	valid, err := user_oauth2_password.ValidUsernamePassword(body.Email, body.Password)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return recordJWTLoginFailure(c, plugin.LoginThrottle, identifier, attempt.ReservationID)
		}

		logrus.WithFields(logrus.Fields{
			"error": fmt.Sprintf("%+v\n", err),
		}).Error("Unknow error", err)
		if cancelErr := plugin.LoginThrottle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return throttleUnavailableError(cancelErr)
		}
		return err
	}

	if !valid {
		return recordJWTLoginFailure(c, plugin.LoginThrottle, identifier, attempt.ReservationID)
	}

	var userRecord user_models.UserModel

	err = user_models.UserFindOneByUsername(body.Email, &userRecord)
	if err != nil {
		if cancelErr := plugin.LoginThrottle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return throttleUnavailableError(cancelErr)
		}
		return err
	}

	// Mesma semântica do grant-password: inativo/bloqueado não recebe par de
	// tokens, mesmo com senha válida.
	if !userRecord.Active {
		if err := plugin.LoginThrottle.CancelLoginAttempt(identifier, c, attempt.ReservationID); err != nil {
			return throttleUnavailableError(err)
		}
		result := authenticationJWTJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "warning",
			Message: "Conta não ativada. Por favor, verifique seu email para ativar sua conta.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	if userRecord.Blocked {
		if err := plugin.LoginThrottle.CancelLoginAttempt(identifier, c, attempt.ReservationID); err != nil {
			return throttleUnavailableError(err)
		}
		result := authenticationJWTJSONResponseError{}
		result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
			Status:  "danger",
			Message: "Conta bloqueada. Entre em contato com o suporte.",
		})
		return c.JSON(http.StatusForbidden, &result)
	}

	data, err := user_oauth2_password.Oauth2GenerateAndSaveTokenJWT(ctx, &userRecord)
	if err != nil {
		if cancelErr := plugin.LoginThrottle.CancelLoginAttempt(identifier, c, attempt.ReservationID); cancelErr != nil {
			return throttleUnavailableError(cancelErr)
		}
		return err
	}
	if err := plugin.LoginThrottle.CompleteLoginSuccess(identifier, c, attempt.ReservationID); err != nil {
		return throttleUnavailableError(err)
	}

	registerLoginActivity(userRecord.ID)

	resp := authenticationJWTJSONResponse{
		AccessToken:  &data.AccessToken,
		RefreshToken: &data.RefreshToken,
		ExpiresIn:    &data.ExpiresIn,
		User:         &userRecord,
	}

	return c.JSON(200, &resp)
}

func recordJWTLoginFailure(c echo.Context, throttle *security.LoginThrottle, identifier, reservationID string) error {
	if err := throttle.RecordLoginFailure(identifier, c, reservationID); err != nil {
		return throttleUnavailableError(err)
	}
	remaining, err := throttle.WaitTimeRemaining(identifier, c)
	if err != nil {
		return throttleUnavailableError(err)
	}
	return invalidJWTLogin(c, remaining, remaining > 0)
}

func invalidJWTLogin(c echo.Context, remaining time.Duration, locked bool) error {
	result := authenticationJWTJSONResponseError{}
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

func throttleUnavailableError(err error) error {
	return &bolo.HTTPError{
		Code:     http.StatusServiceUnavailable,
		Message:  "Authentication temporarily unavailable",
		Internal: err,
	}
}

type refreshTokenRequestBody struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

func refreshGrantErrorResponse(message string) *authenticationJWTJSONResponseError {
	result := authenticationJWTJSONResponseError{}
	result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
		Status:  "danger",
		Message: message,
	})
	return &result
}

// RefreshTokenJWTHandler troca um refresh token válido por um par novo no
// formato JWT (access stateless). Toda a semântica de segurança (rotação
// single-use, graça de reuso idempotente, teto absoluto por família e
// revogação em cadeia quando detecta reuso) vive na lib
// (RotateRefreshTokenWithFormat); aqui apenas mapeamos o resultado para o
// contrato HTTP de sempre (status e mensagens preservados — os frontends
// dependem deles).
func RefreshTokenJWTHandler(c echo.Context) error {
	var body refreshTokenRequestBody
	ctx := c.(*bolo.RequestContext)

	if err := c.Bind(&body); err != nil {
		return c.NoContent(http.StatusNotFound)
	}

	if err := c.Validate(&body); err != nil {
		return err
	}

	pair, refreshedUser, rerr := user_oauth2_password.RotateRefreshTokenWithFormat(ctx, body.RefreshToken, user_oauth2_password.FormatJWT)
	if rerr != nil {
		switch rerr.Kind {
		case user_oauth2_password.ErrExpiredIdle, user_oauth2_password.ErrExpiredAbsolute, user_oauth2_password.ErrReuseDetected:
			// sessão vencida (idle/teto absoluto) e reuso fora da graça são
			// indistinguíveis para o usuário final
			return c.JSON(http.StatusBadRequest, refreshGrantErrorResponse(
				"Sessão expirada. Entre novamente.",
			))

		case user_oauth2_password.ErrUserInvalid:
			// usuário que não existe mais (ID zerado) trata como sessão
			// expirada; inativo/bloqueado mantêm as mensagens de sempre
			if refreshedUser == nil || refreshedUser.ID == 0 {
				return c.JSON(http.StatusBadRequest, refreshGrantErrorResponse(
					"Sessão expirada. Entre novamente.",
				))
			}

			if !refreshedUser.Active {
				result := authenticationJWTJSONResponseError{}
				result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
					Status:  "warning",
					Message: "Conta não ativada. Por favor, verifique seu email para ativar sua conta.",
				})
				return c.JSON(http.StatusForbidden, &result)
			}

			if refreshedUser.Blocked {
				result := authenticationJWTJSONResponseError{}
				result.Messages = append(result.Messages, bolo.BaseErrorResponseMessage{
					Status:  "danger",
					Message: "Conta bloqueada. Entre em contato com o suporte.",
				})
				return c.JSON(http.StatusForbidden, &result)
			}

			// usuário teoricamente válido caiu aqui: trata como sessão expirada
			return c.JSON(http.StatusBadRequest, refreshGrantErrorResponse(
				"Sessão expirada. Entre novamente.",
			))

		default:
			// ErrInternal e kinds futuros: falha de infra (nada foi revogado)
			logrus.WithFields(logrus.Fields{
				"error": rerr,
			}).Error("RefreshTokenJWTHandler error on rotate refresh token")
			return rerr
		}
	}

	if refreshedUser == nil {
		// só ocorre no replay dentro da graça com falha ao carregar o dono
		logrus.Error("RefreshTokenJWTHandler missing user after successful refresh token rotation")
		return errors.New("RefreshTokenJWTHandler: usuário não carregado na rotação do refresh token")
	}

	registerLoginActivity(refreshedUser.ID)

	resp := authenticationJWTJSONResponse{
		AccessToken:  &pair.AccessToken,
		RefreshToken: &pair.RefreshToken,
		ExpiresIn:    &pair.ExpiresIn,
		User:         refreshedUser,
	}

	return c.JSON(200, &resp)
}
