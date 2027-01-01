package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A user who failed until the account locked, then reset the password through
// the emailed link, can sign in with it at once: the lock used to outlive the
// reset, and the new, right password was refused until it ended.
func TestResetPassword_ClearsTheAutomaticLock(t *testing.T) {
	s, repo := resetTestService(t)
	s.maxFailedAttempts, s.lockoutDuration = 5, 15*time.Minute
	ctx := context.Background()
	for i := 0; i < s.maxFailedAttempts; i++ {
		_ = s.checkPasswordWithLockout(ctx, repo.users[5], "wrong", "")
	}
	if !repo.users[5].IsLocked() {
		t.Fatal("five wrong passwords did not lock the account")
	}

	resetWithFreshLink(t, s, repo)
	if err := s.checkPasswordWithLockout(ctx, repo.users[5], "A-New-Password-9!", ""); err != nil {
		t.Fatalf("sign-in after the reset: %v", err)
	}
	// The count starts over too: one mistake does not lock the account again.
	_ = s.checkPasswordWithLockout(ctx, repo.users[5], "wrong", "")
	if repo.users[5].IsLocked() {
		t.Fatal("one wrong password after the reset locked the account")
	}
}

// An admin's block is a lock far in the future: resetting the password does
// not lift it.
func TestResetPassword_KeepsAnAdminBlock(t *testing.T) {
	s, repo := resetTestService(t)
	s.maxFailedAttempts, s.lockoutDuration = 5, 15*time.Minute
	block := time.Now().Add(100 * 365 * 24 * time.Hour) // as userService.Block
	repo.users[5].LockedUntil = &block

	resetWithFreshLink(t, s, repo)
	if err := s.checkPasswordWithLockout(context.Background(), repo.users[5], "A-New-Password-9!", ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("blocked user after a reset: %v, want ErrAccountLocked", err)
	}
}

func resetWithFreshLink(t *testing.T, s *authService, repo *lockoutUserRepo) {
	t.Helper()
	link, err := s.tokenService.GeneratePasswordResetToken(repo.users[5].Email, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(context.Background(), link, "A-New-Password-9!"); err != nil {
		t.Fatalf("reset: %v", err)
	}
}
