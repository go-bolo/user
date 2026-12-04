package user_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	approvals "github.com/approvals/go-approval-tests"
	"github.com/go-bolo/bolo"
	"github.com/go-bolo/user"
	user_helpers "github.com/go-bolo/user/helpers"
	user_models "github.com/go-bolo/user/models"
	auth_oauth2_password "github.com/go-bolo/user/oauth2_password"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	"github.com/alicebob/miniredis/v2"
	"github.com/brianvoe/gofakeit/v6"
)

func TestAuthController_GetCurrentUser(t *testing.T) {
	s := miniredis.RunT(t)

	mockedDB := redis.NewClient(&redis.Options{
		Addr: s.Addr(),
	})

	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	u := GetCurrentUser(t)

	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	err := u.Save(ctx)
	assert.NoError(t, err)
	defer u.Delete()

	type fields struct {
		App bolo.App
	}
	type args struct {
		user *user_models.UserModel

		accept string
		data   io.Reader
		url    string
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		expectedBody   *user_models.UserModelPublic
		expectedStatus int
		wantErr        bool
	}{
		{
			name: "authenticatedRequest",
			fields: fields{
				App: app,
			},
			args: args{
				user: GetCurrentUser(t),

				url:    "/auth/current",
				accept: "application/json",
			},
			expectedBody:   user_models.NewUserModelPublicFromUserModel(GetCurrentUser(t)),
			expectedStatus: http.StatusOK,
			wantErr:        false,
		},
		{
			name: "unAuthenticated request",
			fields: fields{
				App: app,
			}, args: args{
				url:    "/auth/current",
				accept: "application/json",
			},
			expectedBody:   user_models.NewUserModelPublicFromUserModel(&user_models.UserModel{}),
			expectedStatus: http.StatusOK,
			wantErr:        false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := app.GetRouter()
			ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})

			req := httptest.NewRequest(http.MethodGet, tt.args.url, tt.args.data)
			req.Header.Set(echo.HeaderAccept, tt.args.accept)
			// Body content type:
			req.Header.Set(echo.HeaderContentType, "application/json")

			if tt.args.user != nil {
				authToken, err := auth_oauth2_password.Oauth2GenerateAndSaveToken(ctx, tt.args.user)
				assert.Nil(t, err)
				req.Header.Set(echo.HeaderAuthorization, "Bearer "+authToken.AccessToken)
			}

			rec := httptest.NewRecorder() // run the request:
			e.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code)

			switch tt.args.accept {
			case "application/json":
				approvals.VerifyJSONBytes(t, rec.Body.Bytes())
			}
		})
	}

}

func TestAuthController_Signup(t *testing.T) {
	s := miniredis.RunT(t)

	mockedDB := redis.NewClient(&redis.Options{
		Addr: s.Addr(),
	})

	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	e := app.GetRouter()

	type fields struct {
		App bolo.App
	}
	type args struct {
		body user.SignupBody
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		expectedBody   user.SignupResponse
		expectedStatus int
		wantErr        bool
	}{
		{
			name: "success",
			fields: fields{
				App: app,
			}, args: args{
				body: user.SignupBody{
					AcceptTerms:  true,
					Username:     "alberto",
					Email:        "user@linkysystems.com",
					ConfirmEmail: "user@linkysystems.com",
					DisplayName:  "Alberto",
					FullName:     "Alberto Souza",
				},
			},
			expectedBody: user.SignupResponse{User: &user_models.UserModel{
				ID:           1,
				AcceptTerms:  true,
				Username:     "alberto",
				Email:        "user@linkysystems.com",
				ConfirmEmail: "",
				DisplayName:  "Alberto",
				FullName:     "Alberto Souza",
			}},
			expectedStatus: http.StatusOK,
			wantErr:        false,
		},
		{
			name: "error invalid username",
			fields: fields{
				App: app,
			}, args: args{
				body: user.SignupBody{
					AcceptTerms:  true,
					Username:     "alberto **{{",
					Email:        "user@linkysystems.com",
					ConfirmEmail: "user@linkysystems.com",
					DisplayName:  "Alberto",
					FullName:     "Alberto Souza",
				},
			},
			expectedBody: user.SignupResponse{
				Errors: []*bolo.ValidationFieldError{
					{
						Field:   "username",
						Message: "invalid username",
					},
				},
			},
			expectedStatus: http.StatusBadRequest,
			wantErr:        false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "/auth/signup", strings.NewReader(tt.args.body.ToJSON()))
			assert.Nil(t, err)
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.Request().Header.Set("Accept", "application/json")
			c.Request().Header.Set("Content-Type", "application/json")

			ctx := bolo.NewRequestContext(&bolo.RequestContextOpts{EchoContext: c})

			ctl := &user.AuthController{
				App: tt.fields.App,
			}
			if err := ctl.Signup(ctx); (err != nil) != tt.wantErr {
				t.Errorf("AuthController.Signup() error = %v, wantErr %v", err, tt.wantErr)
			} else {
				var respBody user.SignupResponse
				err = json.Unmarshal(rec.Body.Bytes(), &respBody)
				assert.Nil(t, err)

				if respBody.User != nil {
					assert.NotEqual(t, respBody.User.ID, 0)
					tt.expectedBody.User.ID = respBody.User.ID
					respBody.User.UpdatedAt = tt.expectedBody.User.UpdatedAt
					respBody.User.CreatedAt = tt.expectedBody.User.CreatedAt
				}

				assert.Equal(t, tt.expectedBody, respBody)

				if respBody.User != nil {
					respBody.User.Delete()
				}
			}

			assert.Equal(t, tt.expectedStatus, rec.Result().StatusCode)
		})
	}
}

func TestAuthController_Logout(t *testing.T) {
	s := miniredis.RunT(t)

	mockedDB := redis.NewClient(&redis.Options{
		Addr: s.Addr(),
	})

	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)

	type fields struct {
		App bolo.App
	}
	type args struct {
		method         string
		oauth2Password bool
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		wantErr        bool
		expectedStatus int
	}{
		{
			name: "successfully logout with GET",
			args: args{
				method:         http.MethodGet,
				oauth2Password: true,
			},
			expectedStatus: 200,
		},
		{
			name: "successfully logout with POST",
			args: args{
				method:         http.MethodPost,
				oauth2Password: true,
			},
			expectedStatus: 200,
		},
		{
			name: "successfully skip if not authenticated",
			args: args{
				method:         http.MethodGet,
				oauth2Password: false,
			},
			expectedStatus: 200,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := app.GetRouter()
			ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})

			u := GetCurrentUser(t)
			err := u.Save(ctx)
			assert.NoError(t, err)
			defer u.Delete()

			// Request logout:
			req := httptest.NewRequest(tt.args.method, "/auth/logout", nil)
			rec := httptest.NewRecorder()

			var authToken auth_oauth2_password.Oauth2TokenData
			if tt.args.oauth2Password {
				var err error
				authToken, err = auth_oauth2_password.Oauth2GenerateAndSaveToken(ctx, u)
				assert.Nil(t, err)
				req.Header.Set(echo.HeaderAuthorization, "Bearer "+authToken.AccessToken)
			}

			e.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code)
			assert.Equal(t, "{}\n", rec.Body.String())

			// Check if the session still exists:
			req2 := httptest.NewRequest(http.MethodGet, "/auth/current", nil)
			if tt.args.oauth2Password {
				req2.Header.Set(echo.HeaderAuthorization, "Bearer "+authToken.AccessToken)
			}
			rec2 := httptest.NewRecorder()
			e.ServeHTTP(rec2, req2)

			assert.Equal(t, http.StatusOK, rec2.Code)
			assert.Equal(t, "{}\n", rec2.Body.String())
		})
	}
}

// TestAuthController_LogoutRevokesRefreshTokenFamily cobre o logout estendido:
// X-Refresh-Token (ou body) revoga a família de refresh tokens, não só o
// access token do header Authorization.
func TestAuthController_LogoutRevokesRefreshTokenFamily(t *testing.T) {
	s := miniredis.RunT(t)

	mockedDB := redis.NewClient(&redis.Options{
		Addr: s.Addr(),
	})

	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)

	u := user_models.UserModel{
		Username:    gofakeit.UUID(),
		Email:       gofakeit.Email(),
		DisplayName: "Logout Refresh Test User",
		Active:      true,
	}

	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	err := u.Save(ctx)
	assert.NoError(t, err)
	defer u.Delete()

	// login (formato legado) + primeira rotação criam a família no storage:
	authToken, err := auth_oauth2_password.Oauth2GenerateAndSaveToken(ctx, &u)
	assert.Nil(t, err)

	pair, _, rerr := auth_oauth2_password.RotateRefreshToken(ctx, authToken.RefreshToken)
	assert.Nil(t, rerr)
	assert.NotNil(t, pair)

	storageCtx := context.Background()
	familyID, err := auth_oauth2_password.StorageDBWriter.Get(storageCtx, auth_oauth2_password.RefreshTokenTombKeyPrefix+authToken.RefreshToken).Result()
	assert.NoError(t, err)
	assert.NotEmpty(t, familyID)

	assert.Equal(t, int64(1), auth_oauth2_password.StorageDBWriter.Exists(storageCtx, auth_oauth2_password.RefreshTokenKeyPrefix+pair.RefreshToken).Val())

	// logout levando o refresh token do par novo via header:
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.Header.Set("X-Refresh-Token", pair.RefreshToken)
	rec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	// família revogada: refresh ativo e índice da família sumiram do storage
	assert.Equal(t, int64(0), auth_oauth2_password.StorageDBWriter.Exists(storageCtx, auth_oauth2_password.RefreshTokenKeyPrefix+pair.RefreshToken).Val())
	assert.Equal(t, int64(0), auth_oauth2_password.StorageDBWriter.Exists(storageCtx, auth_oauth2_password.RefreshTokenFamilyKeyPrefix+familyID).Val())
}

func TestAuthController_Activate(t *testing.T) {
	type fields struct {
		App bolo.App
	}
	type args struct {
		c echo.Context
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctl := &user.AuthController{
				App: tt.fields.App,
			}
			if err := ctl.Activate(tt.args.c); (err != nil) != tt.wantErr {
				t.Errorf("AuthController.Activate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthController_CheckIfResetPasswordTokenIsValid(t *testing.T) {
	type fields struct {
		App bolo.App
	}
	type args struct {
		c echo.Context
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctl := &user.AuthController{
				App: tt.fields.App,
			}
			if err := ctl.CheckIfResetPasswordTokenIsValid(tt.args.c); (err != nil) != tt.wantErr {
				t.Errorf("AuthController.CheckIfResetPasswordTokenIsValid() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthController_ForgotPasswordUpdate(t *testing.T) {
	type fields struct {
		App bolo.App
	}
	type args struct {
		c echo.Context
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctl := &user.AuthController{
				App: tt.fields.App,
			}
			if err := ctl.ForgotPasswordUpdate(tt.args.c); (err != nil) != tt.wantErr {
				t.Errorf("AuthController.ForgotPasswordUpdate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthController_UpdatePassword(t *testing.T) {
	type fields struct {
		App bolo.App
	}
	type args struct {
		c echo.Context
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctl := &user.AuthController{
				App: tt.fields.App,
			}
			if err := ctl.UpdatePassword(tt.args.c); (err != nil) != tt.wantErr {
				t.Errorf("AuthController.UpdatePassword() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNewAuthController(t *testing.T) {
	type args struct {
		cfg *user.NewAuthControllerCFG
	}
	tests := []struct {
		name string
		args args
		want *user.AuthController
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := user.NewAuthController(tt.args.cfg); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewAuthController() = %v, want %v", got, tt.want)
			}
		})
	}
}

// GetCurrentUser devolve o usuário padrão dos testes (dados casam com os
// approvals em testdata/approvals; timestamps vêm do clock mockado do app).
func GetCurrentUser(t *testing.T) *user_models.UserModel {
	t.Helper()

	return &user_models.UserModel{
		ID:          2,
		Username:    "alberto",
		Email:       "alberto@example.com",
		DisplayName: "Alberto Contato",
		Language:    "pt-br",
		Active:      true,
		CreatedAt:   time.Date(2017, 10, 11, 19, 46, 40, 0, time.UTC),
	}
}

func TestGenericUserWritesIgnorePrivilegedFields(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	assert.NoError(t, app.SetRolePermission("owner", "update_user", true))
	assert.NoError(t, app.SetRolePermission("owner", "create_user", true))
	assert.NoError(t, app.SetRolePermission("owner", "manage_users", false))

	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	actor := &user_models.UserModel{
		Username:    "sec01-actor",
		Email:       "sec01-actor@example.com",
		DisplayName: "Actor",
		Active:      true,
	}
	assert.NoError(t, actor.SetRoles([]string{"owner"}))
	assert.NoError(t, actor.Save(ctx))
	defer actor.Delete()

	target := &user_models.UserModel{
		Username:    "sec01-target",
		Email:       "sec01-target@example.com",
		DisplayName: "Before",
		Active:      true,
	}
	assert.NoError(t, target.SetRoles([]string{"premium"}))
	assert.NoError(t, target.Save(ctx))
	defer target.Delete()

	token, err := auth_oauth2_password.Oauth2GenerateAndSaveToken(ctx, actor)
	assert.NoError(t, err)

	request := func(method, path, body string, withToken bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, "application/json")
		if withToken {
			req.Header.Set(echo.HeaderAuthorization, "Bearer "+token.AccessToken)
		}
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}

	patchBody := `{"user":{"id":999,"username":"attacker","email":"attacker@example.com","displayName":"Updated","active":false,"blocked":true,"roles":["administrator"],"rolesText":"[\"administrator\"]"}}`
	selfPatch := request(http.MethodPatch, "/api/user/"+actor.GetID(), patchBody, true)
	assert.Equal(t, http.StatusOK, selfPatch.Code)
	var storedActor user_models.UserModel
	assert.NoError(t, app.GetDB().First(&storedActor, actor.ID).Error)
	assert.Equal(t, "Updated", storedActor.DisplayName)
	assert.Equal(t, "sec01-actor", storedActor.Username)
	assert.Equal(t, "sec01-actor@example.com", storedActor.Email)
	assert.Equal(t, []string{"owner"}, storedActor.GetRoles())

	patch := request(http.MethodPatch, "/api/user/"+target.GetID(), patchBody, true)
	assert.Equal(t, http.StatusOK, patch.Code)
	var storedTarget user_models.UserModel
	assert.NoError(t, app.GetDB().First(&storedTarget, target.ID).Error)
	assert.Equal(t, "Updated", storedTarget.DisplayName)
	assert.Equal(t, "sec01-target", storedTarget.Username)
	assert.Equal(t, "sec01-target@example.com", storedTarget.Email)
	assert.True(t, storedTarget.Active)
	assert.False(t, storedTarget.Blocked)
	assert.Equal(t, []string{"premium"}, storedTarget.GetRoles())

	createBody := `{"user":{"id":999,"username":"attacker","email":"attacker@example.com","displayName":"Created","active":true,"blocked":true,"roles":["administrator"],"rolesText":"[\"administrator\"]"}}`
	created := request(http.MethodPost, "/api/user", createBody, true)
	assert.Equal(t, http.StatusCreated, created.Code)
	var createResponse struct {
		User user_models.UserModel `json:"user"`
	}
	assert.NoError(t, json.Unmarshal(created.Body.Bytes(), &createResponse))
	defer createResponse.User.Delete()
	assert.NotZero(t, createResponse.User.ID)
	assert.NotEqual(t, "attacker", createResponse.User.Username)
	assert.Empty(t, createResponse.User.GetRoles())
	assert.False(t, createResponse.User.Active)
	assert.False(t, createResponse.User.Blocked)
	assert.Equal(t, "Created", createResponse.User.DisplayName)
	assert.Equal(t, "attacker@example.com", createResponse.User.Email)

	assert.Equal(t, http.StatusUnauthorized, request(http.MethodPost, "/acl/user/"+target.GetID()+"/roles", `{"userRoles":["administrator"]}`, false).Code)
	assert.Equal(t, http.StatusForbidden, request(http.MethodPost, "/acl/user/"+target.GetID()+"/roles", `{"userRoles":["administrator"]}`, true).Code)
	assert.NoError(t, app.SetRolePermission("owner", "manage_users", true))
	assert.Equal(t, http.StatusOK, request(http.MethodPost, "/acl/user/"+target.GetID()+"/roles", `{"userRoles":["administrator"]}`, true).Code)
	assert.NoError(t, app.GetDB().First(&storedTarget, target.ID).Error)
	assert.Equal(t, []string{"administrator"}, storedTarget.GetRoles())
}

func TestForgotPasswordInvalidTokenDoesNotLeak(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	u := &user_models.UserModel{
		Username: "sec05-user", Email: "sec05-user@example.com", DisplayName: "Test", Active: true,
	}
	assert.NoError(t, u.Save(ctx))
	defer u.Delete()

	secret := "invalid-reset-token-for-regression"
	req := httptest.NewRequest(http.MethodPost, "/api/v2/auth/forgot-password/process", strings.NewReader(`{"token":"`+secret+`","userID":"`+u.GetID()+`","newPassword":"unused","rNewPassword":"unused"}`))
	req.Header.Set(echo.HeaderContentType, "application/json")
	rec := httptest.NewRecorder()
	echoCtx := app.GetRouter().NewContext(req, rec)
	requestCtx := bolo.NewRequestContext(&bolo.RequestContextOpts{EchoContext: echoCtx})
	controller := &user.AuthController{App: app}

	err := controller.ForgotPassword_Process(requestCtx)
	assert.Error(t, err)
	assert.NotContains(t, err.Error(), secret)

	pageReq := httptest.NewRequest(http.MethodGet, "/auth/"+u.GetID()+"/forgot-password/reset?t="+secret, nil)
	pageRec := httptest.NewRecorder()
	pageEchoCtx := app.GetRouter().NewContext(pageReq, pageRec)
	pageEchoCtx.SetParamNames("userID")
	pageEchoCtx.SetParamValues(u.GetID())
	pageCtx := bolo.NewRequestContext(&bolo.RequestContextOpts{EchoContext: pageEchoCtx})
	err = controller.ForgotPassword_ResetPage(pageCtx)
	assert.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
}

func TestForgotPasswordEmailUnavailableDoesNotLogResetToken(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	u := &user_models.UserModel{
		Username: "sec05-mail-user", Email: "sec05-mail-user@example.com", DisplayName: "Test", Active: true,
	}
	assert.NoError(t, u.Save(ctx))
	defer u.Delete()

	var logs bytes.Buffer
	previousOutput := logrus.StandardLogger().Out
	logrus.SetOutput(&logs)
	t.Cleanup(func() { logrus.SetOutput(previousOutput) })

	req := httptest.NewRequest(http.MethodPost, "/auth/forgot-password", strings.NewReader(`{"email":"sec05-mail-user@example.com"}`))
	req.Header.Set(echo.HeaderContentType, "application/json")
	req.Header.Set(echo.HeaderAccept, "application/json")
	rec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	var token user_models.AuthTokenModel
	assert.NoError(t, app.GetDB().Where("userId = ? AND tokenType = ?", u.GetID(), "resetPassword").First(&token).Error)
	defer token.Delete()
	assert.NotEmpty(t, token.Token)
	assert.NotContains(t, logs.String(), token.Token)
	assert.NotContains(t, logs.String(), "resetTokenURL")
	assert.NotContains(t, logs.String(), "/forgot-password/reset?t=")
}

func TestForgotPasswordValidTokenResetsPassword(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	ctx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	u := &user_models.UserModel{
		Username: "sec05-reset-user", Email: "sec05-reset-user@example.com", DisplayName: "Test", Active: true,
	}
	assert.NoError(t, u.Save(ctx))
	defer u.Delete()
	assert.NoError(t, u.SetPassword("old-reset-password-strong"))
	token, err := user_models.CreateAuthToken(u.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer token.Delete()

	body, err := json.Marshal(map[string]string{
		"token": token.Token, "userID": u.GetID(), "newPassword": "new-reset-password-strong", "rNewPassword": "new-reset-password-strong",
	})
	assert.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v2/auth/forgot-password/process", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, "application/json")
	rec := httptest.NewRecorder()
	echoCtx := app.GetRouter().NewContext(req, rec)
	requestCtx := bolo.NewRequestContext(&bolo.RequestContextOpts{EchoContext: echoCtx})
	controller := &user.AuthController{App: app}

	assert.NoError(t, controller.ForgotPassword_Process(requestCtx))
	validPassword, err := user_models.ValidUsernamePassword(u.Email, "new-reset-password-strong")
	assert.NoError(t, err)
	assert.True(t, validPassword)
	var tokenCount int64
	assert.NoError(t, app.GetDB().Model(&user_models.AuthTokenModel{}).Where("token = ?", token.Token).Count(&tokenCount).Error)
	assert.Zero(t, tokenCount)
	var updated user_models.UserModel
	assert.NoError(t, app.GetDB().First(&updated, u.ID).Error)
	validPassword, err = updated.ValidPassword("new-reset-password-strong")
	assert.NoError(t, err)
	assert.True(t, validPassword)
}

func TestForgotPasswordTokenExpiresAfterOneHour(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	account := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Expired reset", Active: true,
	}
	assert.NoError(t, account.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer account.Delete()

	token, err := user_models.CreateAuthToken(account.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer token.Delete()
	token.CreatedAt = time.Now().Add(-user_models.PasswordResetTokenLifetime - time.Second)
	assert.NoError(t, token.Save())

	valid, _, err := user_models.ValidAuthToken(account.GetID(), token.Token)
	assert.NoError(t, err)
	assert.False(t, valid)

	otherToken, err := user_models.CreateAuthToken(account.GetID(), "accessToken")
	assert.NoError(t, err)
	defer otherToken.Delete()
	valid, _, err = user_models.ValidAuthToken(account.GetID(), otherToken.Token)
	assert.NoError(t, err)
	assert.False(t, valid, "non-reset auth tokens must not authorize password reset")
}

func TestPasswordResetInvalidatesSessionAndAllowsLoginDuringIPLock(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	for name, source := range map[string]string{
		"site/auth/login":      "login page",
		"site/layouts/default": "{{.Ctx.Content}}",
		"site/html":            "{{.Ctx.Content}}",
	} {
		_, err := app.GetTemplates().New(name).Parse(source)
		assert.NoError(t, err)
	}
	account := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Reset session", Active: true,
	}
	assert.NoError(t, account.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer account.Delete()
	assert.NoError(t, account.SetPassword("before-reset-password"))

	login := func(password string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"email": account.Email, "password": password})
		assert.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
		req.RemoteAddr = "192.0.2.77:1234"
		req.Header.Set(echo.HeaderContentType, "application/json")
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}
	firstLogin := login("before-reset-password")
	assert.Equal(t, http.StatusFound, firstLogin.Code)
	var sessionCookie *http.Cookie
	for _, candidate := range firstLogin.Result().Cookies() {
		if candidate.Name == "session" {
			sessionCookie = candidate
		}
	}
	if assert.NotNil(t, sessionCookie) {
		for i := 0; i < 3; i++ {
			assert.NotEqual(t, http.StatusFound, login("incorrect-password").Code)
		}
	}

	token, err := user_models.CreateAuthToken(account.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer token.Delete()
	body, err := json.Marshal(map[string]string{
		"token": token.Token, "userID": account.GetID(), "newPassword": "after-reset-password", "rNewPassword": "after-reset-password",
	})
	assert.NoError(t, err)
	resetReq := httptest.NewRequest(http.MethodPost, "/api/v2/auth/forgot-password/process", bytes.NewReader(body))
	resetReq.RemoteAddr = "192.0.2.77:1234"
	resetReq.Header.Set(echo.HeaderContentType, "application/json")
	resetRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(resetRec, resetReq)
	assert.Equal(t, http.StatusOK, resetRec.Code)

	assert.Equal(t, http.StatusFound, login("after-reset-password").Code, "reset permits this account to log in without clearing shared IP history")
	if sessionCookie != nil {
		staleReq := httptest.NewRequest(http.MethodGet, "/auth/current", nil)
		staleReq.AddCookie(sessionCookie)
		staleRec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(staleRec, staleReq)
		assert.Equal(t, http.StatusOK, staleRec.Code)
		var expired bool
		for _, candidate := range staleRec.Result().Cookies() {
			if candidate.Name == "session" && candidate.MaxAge < 0 {
				expired = true
			}
		}
		assert.True(t, expired, "password change invalidates the previously issued session")
	}
}

func TestSessionCookieSecurityAcrossLifecycle(t *testing.T) {
	t.Setenv("GO_ENV", "production")
	t.Setenv("SITE_SESSION_HTTP_ONLY", "false")
	t.Setenv("SITE_SESSION_PATH", "/")
	t.Setenv("SITE_SESSION_RESAVE", "true")

	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB

	app := NewApp(t)
	u := &user_models.UserModel{
		Username: "sec02-session-user", Email: "sec02-session-user@example.com", DisplayName: "Test", Active: true,
	}
	assert.NoError(t, u.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer u.Delete()
	assert.NoError(t, u.SetPassword("session-test-password"))

	options := user_helpers.GetSessionOptions(app)
	assert.True(t, options.HttpOnly)
	assert.True(t, options.Secure)
	assert.Equal(t, http.SameSiteLaxMode, options.SameSite)
	assert.Equal(t, "/", options.Path)

	assertCookie := func(t *testing.T, rec *httptest.ResponseRecorder, expired bool) *http.Cookie {
		t.Helper()
		var cookie *http.Cookie
		for _, candidate := range rec.Result().Cookies() {
			if candidate.Name == "session" {
				cookie = candidate
				break
			}
		}
		if assert.NotNil(t, cookie) {
			assert.True(t, cookie.HttpOnly)
			assert.True(t, cookie.Secure)
			assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
			assert.Equal(t, "/", cookie.Path)
			if expired {
				assert.Less(t, cookie.MaxAge, 0)
			}
		}
		return cookie
	}

	loginBody, err := json.Marshal(map[string]string{"email": u.Email, "password": "session-test-password"})
	assert.NoError(t, err)
	loginReq := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(loginBody))
	loginReq.Header.Set(echo.HeaderContentType, "application/json")
	loginRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(loginRec, loginReq)
	assert.Equal(t, http.StatusFound, loginRec.Code)
	loginCookie := assertCookie(t, loginRec, false)
	if loginCookie == nil {
		t.Fatal("login did not set session cookie")
	}

	resaveReq := httptest.NewRequest(http.MethodGet, "/auth/current", nil)
	resaveReq.AddCookie(loginCookie)
	resaveRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(resaveRec, resaveReq)
	assert.Equal(t, http.StatusOK, resaveRec.Code)
	resavedCookie := assertCookie(t, resaveRec, false)
	if resavedCookie == nil {
		t.Fatal("session re-save did not set cookie")
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	logoutReq.AddCookie(resavedCookie)
	logoutRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(logoutRec, logoutReq)
	assertCookie(t, logoutRec, true)

	staleReq := httptest.NewRequest(http.MethodGet, "/auth/current", nil)
	staleReq.AddCookie(&http.Cookie{Name: "session", Value: "stale-session-id"})
	staleRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(staleRec, staleReq)
	assertCookie(t, staleRec, true)
}

func TestSessionCookieRemainsUsableOverDevelopmentHTTP(t *testing.T) {
	t.Setenv("GO_ENV", "development")
	t.Setenv("SITE_SESSION_HTTP_ONLY", "false")
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	options := user_helpers.GetSessionOptions(app)
	assert.True(t, options.HttpOnly)
	assert.False(t, options.Secure)
	assert.Equal(t, http.SameSiteLaxMode, options.SameSite)
	u := &user_models.UserModel{
		Username: "sec02-development-user", Email: "sec02-development-user@example.com", DisplayName: "Test", Active: true,
	}
	assert.NoError(t, u.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer u.Delete()
	assert.NoError(t, u.SetPassword("session-test-password"))
	body, err := json.Marshal(map[string]string{"email": u.Email, "password": "session-test-password"})
	assert.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, "application/json")
	rec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusFound, rec.Code)
	var sessionCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "session" {
			sessionCookie = cookie
			break
		}
	}
	assert.NotNil(t, sessionCookie)
	assert.True(t, sessionCookie.HttpOnly)
	assert.False(t, sessionCookie.Secure)
	assert.Equal(t, http.SameSiteLaxMode, sessionCookie.SameSite)
	assert.Equal(t, "/", sessionCookie.Path)
}

func TestLoginEndpointsThrottleFailuresAndResetOnSuccess(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	for name, source := range map[string]string{
		"site/auth/login":      "login page",
		"site/layouts/default": "{{.Ctx.Content}}",
		"site/html":            "{{.Ctx.Content}}",
	} {
		_, err := app.GetTemplates().New(name).Parse(source)
		assert.NoError(t, err)
	}
	u := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Throttle Test", Active: true,
	}
	assert.NoError(t, u.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer u.Delete()
	assert.NoError(t, u.SetPassword("throttle-valid-password"))
	noPasswordUser := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "No Password Test", Active: true,
	}
	assert.NoError(t, noPasswordUser.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer noPasswordUser.Delete()
	sessionUser := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Session Throttle Test", Active: true,
	}
	assert.NoError(t, sessionUser.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer sessionUser.Delete()
	assert.NoError(t, sessionUser.SetPassword("session-throttle-password"))

	doOAuthLogin := func(identifier, password, remoteIP string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"grant_type": "password", "email": identifier, "password": password})
		assert.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/auth/grant-password/authenticate", bytes.NewReader(body))
		req.RemoteAddr = remoteIP + ":1234"
		req.Header.Set(echo.HeaderContentType, "application/json")
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}

	unknown := doOAuthLogin("missing@example.com", "wrong", "192.0.2.40")
	wrong := doOAuthLogin(u.Email, "wrong", "192.0.2.41")
	assert.Equal(t, http.StatusBadRequest, unknown.Code)
	assert.Equal(t, http.StatusBadRequest, wrong.Code)
	assert.JSONEq(t, unknown.Body.String(), wrong.Body.String(), "unknown and wrong credentials must be indistinguishable")
	missingPassword := doOAuthLogin(noPasswordUser.Email, "unused", "192.0.2.47")
	assert.Equal(t, http.StatusBadRequest, missingPassword.Code)
	assert.JSONEq(t, unknown.Body.String(), missingPassword.Body.String(), "accounts without password records must be indistinguishable")

	doSessionLogin := func(identifier, password, remoteIP string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"email": identifier, "password": password})
		assert.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
		req.RemoteAddr = remoteIP + ":1234"
		req.Header.Set(echo.HeaderContentType, "application/json")
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}
	unknownSession := doSessionLogin("missing-session@example.com", "wrong", "192.0.2.48")
	wrongSession := doSessionLogin(sessionUser.Email, "wrong", "192.0.2.49")
	assert.Equal(t, http.StatusOK, unknownSession.Code)
	assert.Equal(t, http.StatusOK, wrongSession.Code)
	assert.Equal(t, unknownSession.Body.String(), wrongSession.Body.String(), "session login must not reveal account existence")
	for i := 0; i < 3; i++ {
		assert.NotEqual(t, http.StatusFound, doSessionLogin(sessionUser.Email, "wrong", fmt.Sprintf("192.0.2.%d", 60+i)).Code)
	}
	blockedSession := doSessionLogin(sessionUser.Username, "session-throttle-password", "192.0.2.63")
	assert.NotEqual(t, http.StatusFound, blockedSession.Code)
	assert.NotEmpty(t, blockedSession.Header().Get("Retry-After"))
	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusOK, doSessionLogin(sessionUser.Email, "wrong", "192.0.2.46").Code)
	}
	assert.NotEqual(t, http.StatusFound, doSessionLogin(sessionUser.Email, "session-throttle-password", "192.0.2.46").Code)

	// A real success clears account failures, so a fresh IP starts below threshold.
	assert.Equal(t, http.StatusBadRequest, doOAuthLogin(u.Email, "wrong", "192.0.2.43").Code)
	assert.Equal(t, http.StatusOK, doOAuthLogin(u.Email, "throttle-valid-password", "192.0.2.44").Code)
	assert.Equal(t, http.StatusBadRequest, doOAuthLogin(u.Email, "wrong", "192.0.2.45").Code)
	assert.Equal(t, http.StatusOK, doOAuthLogin(u.Email, "throttle-valid-password", "192.0.2.45").Code)

	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusBadRequest, doOAuthLogin(strings.ToUpper(u.Email), "wrong", "192.0.2.42").Code)
	}
	blocked := doOAuthLogin(u.Email, "throttle-valid-password", "192.0.2.42")
	assert.Equal(t, http.StatusBadRequest, blocked.Code)
	assert.Contains(t, blocked.Body.String(), "Email ou senha incorretos.")
	assert.Contains(t, blocked.Body.String(), "retry_after_seconds")
}

func TestLoginEndpointsFailClosedWhenThrottleRedisIsUnavailable(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	failedRedis := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	defer failedRedis.Close()
	app.GetPlugin("auth").(*user.AuthPlugin).LoginThrottle.DBWriter = failedRedis
	app.GetPlugin("AuthOauth2Password").(*auth_oauth2_password.Oauth2PasswordPlugin).LoginThrottle.DBWriter = failedRedis

	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"email":"nobody@example.com","password":"wrong"}`))
	loginReq.Header.Set(echo.HeaderContentType, "application/json")
	loginRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(loginRec, loginReq)
	assert.Equal(t, http.StatusServiceUnavailable, loginRec.Code)

	oauthReq := httptest.NewRequest(http.MethodPost, "/auth/grant-password/authenticate", strings.NewReader(`{"grant_type":"password","email":"nobody@example.com","password":"wrong"}`))
	oauthReq.Header.Set(echo.HeaderContentType, "application/json")
	oauthRec := httptest.NewRecorder()
	app.GetRouter().ServeHTTP(oauthRec, oauthReq)
	assert.Equal(t, http.StatusServiceUnavailable, oauthRec.Code)
}

func TestPasswordPolicyRejectsEveryWriteHandlerWithoutChangingHash(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	assert.NoError(t, app.SetRolePermission("owner", "manage_users", true))

	actor := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Password Policy", Active: true,
	}
	assert.NoError(t, actor.SetRoles([]string{"owner"}))
	assert.NoError(t, actor.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer actor.Delete()
	const currentPassword = "current-safe-phrase"
	assert.NoError(t, actor.SetPassword(currentPassword))

	requestCtx := app.NewRequestContext(&bolo.RequestContextOpts{App: app})
	accessToken, err := auth_oauth2_password.Oauth2GenerateAndSaveToken(requestCtx, actor)
	assert.NoError(t, err)

	getHash := func() string {
		var passwordRecord user_models.PasswordModel
		assert.NoError(t, user_models.FindPasswordByUserID(actor.GetID(), &passwordRecord))
		return passwordRecord.Password
	}
	originalHash := getHash()
	request := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, "application/json")
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+accessToken.AccessToken)
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}
	weak := `{"newPassword":"short","rNewPassword":"short"}`
	assert.Equal(t, http.StatusUnprocessableEntity, request("/auth/"+actor.GetID()+"/new-password", weak).Code)
	assert.Equal(t, originalHash, getHash())
	assert.Equal(t, http.StatusUnprocessableEntity, request("/auth/"+actor.GetID()+"/set-password", weak).Code)
	assert.Equal(t, originalHash, getHash())

	ownBody := `{"password":"` + currentPassword + `","newPassword":"short","rNewPassword":"short"}`
	assert.Equal(t, http.StatusUnprocessableEntity, request("/api/v2/auth/change-password", ownBody).Code)
	assert.Equal(t, originalHash, getHash())
	assert.Equal(t, http.StatusUnprocessableEntity, request("/auth/change-password", ownBody).Code)
	assert.Equal(t, originalHash, getHash())

	mismatchedConfirmation := `{"password":"` + currentPassword + `","newPassword":"a safe passphrase","rNewPassword":"a different passphrase"}`
	assert.NotEqual(t, http.StatusOK, request("/api/v2/auth/change-password", mismatchedConfirmation).Code)
	assert.Equal(t, originalHash, getHash())

	resetToken, err := user_models.CreateAuthToken(actor.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer resetToken.Delete()
	resetBody, err := json.Marshal(map[string]string{
		"token": resetToken.Token, "userID": actor.GetID(), "newPassword": "short", "rNewPassword": "short",
	})
	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, request("/api/v2/auth/forgot-password/process", string(resetBody)).Code)
	assert.Equal(t, originalHash, getHash())
	var tokenCount int64
	assert.NoError(t, app.GetDB().Model(&user_models.AuthTokenModel{}).Where("token = ?", resetToken.Token).Count(&tokenCount).Error)
	assert.EqualValues(t, 1, tokenCount, "rejected password must not consume the reset token")
}

func TestPasswordModelRejectsPolicyWithoutChangingHashAndStrongPasswordAuthenticates(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	account := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Password Model", Active: true,
	}
	assert.NoError(t, account.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer account.Delete()
	const initialPassword = "initial-safe-phrase"
	assert.NoError(t, account.SetPassword(initialPassword))

	var original user_models.PasswordModel
	assert.NoError(t, user_models.FindPasswordByUserID(account.GetID(), &original))
	for _, rejected := range []string{"short", "password1234", strings.Repeat("a", 73)} {
		assert.Error(t, account.SetPassword(rejected))
		var current user_models.PasswordModel
		assert.NoError(t, user_models.FindPasswordByUserID(account.GetID(), &current))
		assert.Equal(t, original.Password, current.Password)
	}
	assert.NoError(t, account.SetPassword(strings.Repeat("x", 72)))
	validAtLimit, err := user_models.ValidUsernamePassword(account.Email, strings.Repeat("x", 72))
	assert.NoError(t, err)
	assert.True(t, validAtLimit)

	const strongPassword = "a calm green meadow"
	assert.NoError(t, account.SetPassword(strongPassword))
	valid, err := user_models.ValidUsernamePassword(account.Email, strongPassword)
	assert.NoError(t, err)
	assert.True(t, valid)
}

func TestForgotPasswordRejectsUnsafeRedirectBeforeChangingPasswordOrConsumingToken(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	account := &user_models.UserModel{
		Username: gofakeit.UUID(), Email: gofakeit.UUID() + "@example.com", DisplayName: "Reset Redirect", Active: true,
	}
	assert.NoError(t, account.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
	defer account.Delete()
	const originalPassword = "original-safe-phrase"
	assert.NoError(t, account.SetPassword(originalPassword))

	getHash := func() string {
		var record user_models.PasswordModel
		assert.NoError(t, user_models.FindPasswordByUserID(account.GetID(), &record))
		return record.Password
	}
	originalHash := getHash()
	token, err := user_models.CreateAuthToken(account.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer token.Delete()

	request := func(redirect, password string, includeRedirect bool) *httptest.ResponseRecorder {
		body := map[string]string{
			"token": token.Token, "userID": account.GetID(), "newPassword": password, "rNewPassword": password,
		}
		if includeRedirect {
			body["redirectOnSucess"] = redirect
		}
		payload, err := json.Marshal(body)
		assert.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v2/auth/forgot-password/process", bytes.NewReader(payload))
		req.Header.Set(echo.HeaderContentType, "application/json")
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}

	unsafeDestinations := []string{
		"https://attacker.example/path",
		"//attacker.example/path",
		"javascript:alert(1)",
		"/\\\\attacker.example/path",
		"/%5c%5cattacker.example/path",
		"/%2f%2fattacker.example/path",
		"/%252f%252fattacker.example/path",
		"/account\r\nLocation: https://attacker.example",
		"/%0d%0aLocation:%20https://attacker.example",
	}
	for _, destination := range unsafeDestinations {
		rec := request(destination, "replacement-safe-phrase", true)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "destination %q must be rejected", destination)
		assert.Empty(t, rec.Header().Get(echo.HeaderLocation))
		assert.Equal(t, originalHash, getHash())
		var tokenCount int64
		assert.NoError(t, app.GetDB().Model(&user_models.AuthTokenModel{}).Where("token = ?", token.Token).Count(&tokenCount).Error)
		assert.EqualValues(t, 1, tokenCount, "invalid destination must not consume reset token")
	}

	local := "/account/security?tab=password"
	validResponse := request(local, "replacement-safe-phrase", true)
	assert.Equal(t, http.StatusFound, validResponse.Code)
	assert.Equal(t, local, validResponse.Header().Get(echo.HeaderLocation))
	valid, err := user_models.ValidUsernamePassword(account.Email, "replacement-safe-phrase")
	assert.NoError(t, err)
	assert.True(t, valid)
	var tokenCount int64
	assert.NoError(t, app.GetDB().Model(&user_models.AuthTokenModel{}).Where("token = ?", token.Token).Count(&tokenCount).Error)
	assert.Zero(t, tokenCount)

	jsonToken, err := user_models.CreateAuthToken(account.GetID(), "resetPassword")
	assert.NoError(t, err)
	defer jsonToken.Delete()
	token = jsonToken
	jsonResponse := request("", "another-safe-phrase", false)
	assert.Equal(t, http.StatusOK, jsonResponse.Code)
	assert.Empty(t, jsonResponse.Header().Get(echo.HeaderLocation))
}

func TestACLPermissionMetadataRequiresManageUsers(t *testing.T) {
	s := miniredis.RunT(t)
	mockedDB := redis.NewClient(&redis.Options{Addr: s.Addr()})
	user.SessionDBWriter = mockedDB
	user.SessionDBReader = mockedDB
	app := NewApp(t)
	assert.NoError(t, app.SetRolePermission("owner", "manage_users", false))

	makeToken := func(role, suffix string) string {
		actor := &user_models.UserModel{
			Username: "sec07-" + suffix, Email: "sec07-" + suffix + "@example.com", DisplayName: "ACL Test", Active: true,
		}
		assert.NoError(t, actor.SetRoles([]string{role}))
		assert.NoError(t, actor.Save(app.NewRequestContext(&bolo.RequestContextOpts{App: app})))
		t.Cleanup(func() { actor.Delete() })
		tokens, err := auth_oauth2_password.Oauth2GenerateAndSaveToken(app.NewRequestContext(&bolo.RequestContextOpts{App: app}), actor)
		assert.NoError(t, err)
		return tokens.AccessToken
	}
	memberToken := makeToken("owner", "member")
	adminToken := makeToken("administrator", "admin")
	request := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/acl/permission", nil)
		if token != "" {
			req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		app.GetRouter().ServeHTTP(rec, req)
		return rec
	}

	unauthenticated := request("")
	assert.Equal(t, http.StatusUnauthorized, unauthenticated.Code)
	assert.NotContains(t, unauthenticated.Body.String(), "roles")
	assert.NotContains(t, unauthenticated.Body.String(), "administrator")
	assert.NotContains(t, unauthenticated.Body.String(), "owner")

	forbidden := request(memberToken)
	assert.Equal(t, http.StatusForbidden, forbidden.Code)
	assert.NotContains(t, forbidden.Body.String(), "roles")
	assert.NotContains(t, forbidden.Body.String(), "administrator")
	assert.NotContains(t, forbidden.Body.String(), "owner")

	admin := request(adminToken)
	assert.Equal(t, http.StatusOK, admin.Code)
	var metadata map[string]json.RawMessage
	assert.NoError(t, json.Unmarshal(admin.Body.Bytes(), &metadata))
	assert.ElementsMatch(t, []string{"roles", "permissions"}, func() []string {
		keys := make([]string, 0, len(metadata))
		for key := range metadata {
			keys = append(keys, key)
		}
		return keys
	}())
	assert.Contains(t, string(metadata["roles"]), "administrator")
}
