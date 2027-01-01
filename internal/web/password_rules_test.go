package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ovander/go-oauth2/internal/dto"
	"github.com/ovander/go-oauth2/internal/model"
	"github.com/ovander/go-oauth2/internal/repository"
	"github.com/ovander/go-oauth2/internal/service"
	"github.com/ovander/go-oauth2/internal/shared/auth"
)

// rulesAuthService refuses a password as the real service does.
type rulesAuthService struct{ service.AuthService }

func (rulesAuthService) refuse(password string) error {
	if err := auth.ValidatePassword(password); err != nil {
		return fmt.Errorf("password validation failed: %w", err)
	}
	return nil
}

func (s rulesAuthService) ResetPassword(_ context.Context, _, password string) error {
	return s.refuse(password)
}

func (s rulesAuthService) AcceptInvite(_ context.Context, _, _, password string) (*dto.LoginResponse, error) {
	return nil, s.refuse(password)
}

func (s rulesAuthService) Signup(_ context.Context, req dto.SignupRequest) (*model.User, string, error) {
	return nil, "", s.refuse(req.Password)
}

type rulesAppRepo struct{ repository.AppRepository }

func (rulesAppRepo) FindByID(context.Context, uint) (*model.App, error) {
	return &model.App{Name: "GPWA"}, nil
}

type passwordPage struct {
	name, token string
	get, submit http.HandlerFunc
}

func passwordPages(t *testing.T) []passwordPage {
	t.Helper()
	km, err := auth.NewKeyManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	ts := auth.NewTokenService(km, auth.TokenConfig{Issuer: "https://auth.example", ResetTokenTTL: time.Hour, InviteTokenTTL: time.Hour})
	h, err := NewWebHandler(rulesAuthService{}, nil, rulesAppRepo{}, nil, ts, "https://auth.example")
	if err != nil {
		t.Fatalf("NewWebHandler: %v", err)
	}
	reset, err := ts.GeneratePasswordResetToken("alice@example.com", 7, &auth.AppContext{AppID: 1, AppName: "GPWA"})
	if err != nil {
		t.Fatalf("reset token: %v", err)
	}
	invite, err := ts.GenerateInviteToken("alice@example.com", 1, "user", 7)
	if err != nil {
		t.Fatalf("invite token: %v", err)
	}
	return []passwordPage{
		{"reset", reset, h.ResetPasswordPage, h.ResetPasswordSubmit},
		{"signup", "", h.SignupPage, h.SignupSubmit},
		{"invite", invite, h.AcceptInvitePage, h.AcceptInviteSubmit},
	}
}

func (p passwordPage) submitPassword(password string) string {
	form := url.Values{
		"token": {p.token}, "name": {"Alice"}, "email": {"alice@example.com"}, "client_id": {"app-1"},
		"password": {password}, "password_confirm": {password},
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	p.submit(rr, req)
	return rr.Body.String()
}

// Each page states the rules auth.ValidatePassword enforces.
func TestPasswordPages_StateTheEnforcedRules(t *testing.T) {
	// The limits the pages quote are the enforced ones: 12 and 72 pass, 11 and 73 do not.
	for length, ok := range map[int]bool{11: false, 12: true, 72: true, 73: false} {
		if err := auth.ValidatePassword("Aa1!" + strings.Repeat("x", length-4)); (err == nil) != ok {
			t.Errorf("a %d-character password: %v; update the three pages with the rule", length, err)
		}
	}
	for _, p := range passwordPages(t) {
		rr := httptest.NewRecorder()
		p.get(rr, httptest.NewRequest(http.MethodGet, "/?token="+url.QueryEscape(p.token), nil))
		for _, want := range []string{"12 to 72 characters", "uppercase", "lowercase", "digit", "special character"} {
			if !strings.Contains(rr.Body.String(), want) {
				t.Errorf("%s page does not mention %q", p.name, want)
			}
		}
	}
}

// A refused password names the rule it broke and keeps the form, so the user
// can try again. The reset page used to say the link was invalid or expired.
func TestPasswordPages_RefusedPasswordNamesTheRule(t *testing.T) {
	cases := map[string]error{
		"Sh0rt!":                         auth.ErrPasswordTooShort,
		"Sh0rt-pw!":                      auth.ErrPasswordTooShort,
		"no-uppercase-1!":                auth.ErrPasswordNoUppercase,
		"No-Digits-Here!":                auth.ErrPasswordNoDigit,
		"NoSpecialChars12":               auth.ErrPasswordNoSpecial,
		"Aa1!" + strings.Repeat("x", 69): auth.ErrPasswordTooLong,
	}
	for _, p := range passwordPages(t) {
		for password, want := range cases {
			body := p.submitPassword(password)
			if !strings.Contains(body, want.Error()) {
				t.Errorf("%s page, password %q: missing %q", p.name, password, want)
			}
			if strings.Contains(body, "invalid or has expired") {
				t.Errorf("%s page, password %q: blames the link", p.name, password)
			}
			if !strings.Contains(body, `name="password_confirm"`) {
				t.Errorf("%s page, password %q: the form is gone", p.name, password)
			}
		}
	}
}

// A dead reset link is still reported as one.
func TestResetPasswordSubmit_DeadLinkIsStillReported(t *testing.T) {
	h, err := NewWebHandler(deadLinkAuthService{}, nil, nil, nil, auth.NewTokenService(nil, auth.TokenConfig{}), "https://auth.example")
	if err != nil {
		t.Fatalf("NewWebHandler: %v", err)
	}
	body := passwordPage{submit: h.ResetPasswordSubmit}.submitPassword("Str0ng-Passw0rd!")
	if !strings.Contains(body, "invalid or has expired") {
		t.Fatal("a used or expired link is not reported")
	}
}

type deadLinkAuthService struct{ service.AuthService }

func (deadLinkAuthService) ResetPassword(context.Context, string, string) error {
	return service.ErrTokenAlreadyUsed
}
