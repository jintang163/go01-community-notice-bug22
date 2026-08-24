package service

import (
	"context"
	"sync"
	"testing"

	"go01-community-notice/internal/model"
	"go01-community-notice/internal/store"
)

type pauseAfterUserRefreshStore struct {
	store.Store
	userID string
	ready  chan struct{}
	resume chan struct{}
	once   sync.Once
}

func (s *pauseAfterUserRefreshStore) GetUserByID(ctx context.Context, id string) (model.User, error) {
	u, err := s.Store.GetUserByID(ctx, id)
	if err != nil || id != s.userID {
		return u, err
	}
	s.once.Do(func() { close(s.ready) })
	select {
	case <-s.resume:
		return u, nil
	case <-ctx.Done():
		return model.User{}, ctx.Err()
	}
}

func TestLoginCannotCreateSessionAfterAccountDeletionCompletes(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	gate := &pauseAfterUserRefreshStore{
		Store:  env.store,
		userID: env.resident.ID,
		ready:  make(chan struct{}),
		resume: make(chan struct{}),
	}
	loginService := NewAuthService(gate, env.hasher, env.sessions, env.clock)

	type result struct {
		token string
		err   error
	}
	loginResult := make(chan result, 1)
	go func() {
		token, _, err := loginService.Login(ctx, env.resident.Username, "res123")
		loginResult <- result{token: token, err: err}
	}()

	<-gate.ready
	if err := env.svc.Auth.DeleteUser(ctx, env.resident.ID, env.admin); err != nil {
		close(gate.resume)
		t.Fatalf("delete resident: %v", err)
	}
	close(gate.resume)

	got := <-loginResult
	if got.err == nil {
		if _, err := env.sessions.Get(got.token); err == nil {
			t.Fatal("login returned a valid session after account deletion had completed")
		}
	}
}
