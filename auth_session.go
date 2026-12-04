package user

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-bolo/bolo"
	user_helpers "github.com/go-bolo/user/helpers"
	user_models "github.com/go-bolo/user/models"
	"github.com/labstack/echo-contrib/session"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
)

// Init - Start the redis session connection
func Init(app bolo.App) {
	initRedisSession()
}

func isPublicRoute(url string) bool {
	return strings.HasPrefix(url, "/health") || strings.HasPrefix(url, "/public")
}

func HandleRequestSessionAuthentication(c echo.Context) error {
	var err error
	ctx := c.(*bolo.RequestContext)

	if !ctx.IsAuthenticated {
		err = sessionAuthenticationHandler(c)
		if err != nil {
			return err
		}
	}

	return nil
}

type SessionData struct {
	UserID string `json:"userId"`
}

func (sd *SessionData) ToJSON() string {
	jsonData, _ := json.Marshal(sd)
	return string(jsonData)
}

func sessionAuthenticationHandler(c echo.Context) error {
	ctx := c.(*bolo.RequestContext)
	authPlugin := ctx.App.GetPlugin("auth").(*AuthPlugin)

	sess, err := session.Get("session", c)
	if err != nil {
		if !strings.Contains(err.Error(), "session store not found") {
			return fmt.Errorf("error on get session: %w", err)
		}
	}

	sess.Options = user_helpers.GetSessionOptions(ctx.App)

	if sess.Values["uid"] == nil {
		seesC, _ := c.Cookie("session")
		if seesC != nil && seesC.Value != "" {
			c.SetCookie(&http.Cookie{
				Name:     "session",
				Value:    "",
				Path:     sess.Options.Path,
				MaxAge:   -1,
				Expires:  time.Now().AddDate(0, -1, 0),
				HttpOnly: sess.Options.HttpOnly,
				Secure:   sess.Options.Secure,
				SameSite: sess.Options.SameSite,
			})
		}
		return nil // not authenticated with sessions
	}

	userId := sess.Values["uid"].(string)
	savedUser := user_models.UserModel{}

	err = user_models.UserFindOne(userId, &savedUser)
	if err != nil {
		logrus.WithFields(logrus.Fields{
			"err":    err,
			"value":  sess.Values,
			"userID": userId,
		}).Error("sessionAuthenticationHandler error on find user")
	}

	if savedUser.ID != 0 {
		var password user_models.PasswordModel
		if err := user_models.FindPasswordByUserID(userId, &password); err != nil {
			return err
		}
		passwordHash, _ := sess.Values["passwordHash"].(string)
		if password.Password == "" || passwordHash == "" || passwordHash != password.Password {
			if err := DeleteUserSession(c); err != nil {
				return err
			}
			return nil
		}

		logrus.WithFields(logrus.Fields{
			"userId": savedUser.ID,
		}).Debug("sessionAuthenticationHandler user authenticated")

		if ctx.AuthenticatedUser == nil {
			ctx.SetAuthenticatedUserAndFillRoles(&savedUser)
		}

		ctx.Session.UserID = ctx.AuthenticatedUser.GetID()
		ctx.IsAuthenticated = true
	}

	if authPlugin.SessionResave && c.Request().Method == http.MethodGet {

		err = sess.Save(c.Request(), c.Response())
		if err != nil {
			logrus.WithFields(logrus.Fields{
				"err":    err,
				"value":  sess.Values,
				"userID": userId,
			}).Error("sessionAuthenticationHandler error on save session")
		}
	}
	return nil
}
