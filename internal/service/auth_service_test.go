package service

import (
	"context"
	"sync"
	"testing"

	"go01-community-notice/internal/model"
	"go01-community-notice/internal/store"
)

type pausedLoginStore struct {
	store.Store
	userID string
	loaded chan struct{}
	resume chan struct{}
	once   sync.Once
}

// GetUserByID 在返回目标用户后暂停一次，精确卡在"凭据重检已通过、建会话尚未执行"
// 的时间窗——这正是删除与登录并发的真正竞态点。
//
// 仅阻塞第一次命中（即登录流程的重检），DeleteUser 内部的 GetUserByID 直接放行，
// 否则会形成"登录持锁等删除、删除等锁"的循环等待。
func (s *pausedLoginStore) GetUserByID(ctx context.Context, id string) (model.User, error) {
	u, err := s.Store.GetUserByID(ctx, id)
	if err != nil || id != s.userID {
		return u, err
	}
	paused := false
	s.once.Do(func() {
		paused = true
		close(s.loaded)
	})
	if !paused {
		return u, nil
	}
	select {
	case <-s.resume:
		return u, nil
	case <-ctx.Done():
		return model.User{}, ctx.Err()
	}
}

func TestDeletedUserCannotFinishPendingLogin(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	gate := &pausedLoginStore{
		Store:  env.store,
		userID: env.resident.ID,
		loaded: make(chan struct{}),
		resume: make(chan struct{}),
	}
	authService := NewAuthService(gate, env.hasher, env.sessions, env.clock)

	type loginResult struct {
		token string
		err   error
	}
	result := make(chan loginResult, 1)
	go func() {
		token, _, err := authService.Login(ctx, env.resident.Username, "res123")
		result <- loginResult{token: token, err: err}
	}()

	<-gate.loaded
	// 此时登录的 GetUserByID 已返回用户但尚未建会话；删除在此间完成。
	if err := authService.DeleteUser(ctx, env.resident.ID, env.admin); err != nil {
		close(gate.resume)
		t.Fatalf("delete resident while login is pending: %v", err)
	}
	close(gate.resume)

	login := <-result
	if login.err == nil {
		if _, err := authService.SessionByToken(login.token); err == nil {
			t.Fatal("a login that started before deletion created a valid session after the user was deleted")
		}
	}
}

func TestAuthLoginSuccess(t *testing.T) {
	env := newTestEnv(t)
	token, u, err := env.svc.Auth.Login(context.Background(), "admin", "admin123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if token == "" {
		t.Error("expected token")
	}
	if u.ID != env.admin.ID {
		t.Errorf("user id mismatch: %s vs %s", u.ID, env.admin.ID)
	}
}

func TestAuthLoginWrongPassword(t *testing.T) {
	env := newTestEnv(t)
	_, _, err := env.svc.Auth.Login(context.Background(), "admin", "wrong")
	if !model.IsInvalidCredentials(err) {
		t.Errorf("expected invalid credentials, got %v", err)
	}
}

func TestAuthLoginUnknownUser(t *testing.T) {
	env := newTestEnv(t)
	_, _, err := env.svc.Auth.Login(context.Background(), "nobody", "x")
	if !model.IsInvalidCredentials(err) {
		t.Errorf("expected invalid credentials, got %v", err)
	}
}

func TestAuthLoginEmpty(t *testing.T) {
	env := newTestEnv(t)
	_, _, err := env.svc.Auth.Login(context.Background(), "", "")
	if !model.IsInvalidCredentials(err) {
		t.Errorf("expected invalid credentials, got %v", err)
	}
}

func TestAuthCreateUserByAdmin(t *testing.T) {
	env := newTestEnv(t)
	u, err := env.svc.Auth.CreateUser(context.Background(), model.UserInput{
		Username: "newresident", Password: "pw1234", Role: model.RoleResident, DisplayName: "新居民",
	}, env.admin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if u.ID == "" {
		t.Error("expected id")
	}
	// 新用户可登录。
	if _, _, err := env.svc.Auth.Login(context.Background(), "newresident", "pw1234"); err != nil {
		t.Fatalf("login new user: %v", err)
	}
}

func TestAuthCreateUserForbidden(t *testing.T) {
	env := newTestEnv(t)
	_, err := env.svc.Auth.CreateUser(context.Background(), model.UserInput{
		Username: "x", Password: "pw1234", Role: model.RoleResident,
	}, env.resident)
	if !model.IsForbidden(err) {
		t.Errorf("expected forbidden, got %v", err)
	}
}

func TestAuthCreateUserValidation(t *testing.T) {
	env := newTestEnv(t)
	cases := []model.UserInput{
		{Username: "ab", Password: "pw1234", Role: model.RoleResident},    // 用户名过短
		{Username: "goodname", Password: "123", Role: model.RoleResident}, // 口令过短
		{Username: "goodname", Password: "pw1234", Role: "unknown"},       // 非法角色
	}
	for i, in := range cases {
		if _, err := env.svc.Auth.CreateUser(context.Background(), in, env.admin); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestAuthCreateUserDuplicate(t *testing.T) {
	env := newTestEnv(t)
	_, err := env.svc.Auth.CreateUser(context.Background(), model.UserInput{
		Username: "admin", Password: "pw1234", Role: model.RoleAdmin,
	}, env.admin)
	if !model.IsAlreadyExists(err) {
		t.Errorf("expected already exists, got %v", err)
	}
}

func TestAuthDeleteUser(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	u, _ := env.svc.Auth.CreateUser(ctx, model.UserInput{Username: "todelete", Password: "pw1234", Role: model.RoleResident}, env.admin)
	if err := env.svc.Auth.DeleteUser(ctx, u.ID, env.admin); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := env.store.GetUserByID(ctx, u.ID); !model.IsNotFound(err) {
		t.Errorf("expected not found after delete, got %v", err)
	}
}

func TestAuthDeleteUserCannotDeleteSelf(t *testing.T) {
	env := newTestEnv(t)
	if err := env.svc.Auth.DeleteUser(context.Background(), env.admin.ID, env.admin); !model.IsConflict(err) {
		t.Errorf("expected conflict deleting self, got %v", err)
	}
}

func TestAuthChangePassword(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	u, _ := env.svc.Auth.CreateUser(ctx, model.UserInput{Username: "changer", Password: "pw1234", Role: model.RoleResident}, env.admin)
	if err := env.svc.Auth.ChangePassword(ctx, u.ID, "pw1234", "newpass123"); err != nil {
		t.Fatalf("change password: %v", err)
	}
	// 旧口令不应再能登录。
	if _, _, err := env.svc.Auth.Login(ctx, "changer", "pw1234"); err == nil {
		t.Error("old password should no longer work")
	}
	// 新口令可登录。
	if _, _, err := env.svc.Auth.Login(ctx, "changer", "newpass123"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}

func TestAuthChangePasswordWrongOld(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if err := env.svc.Auth.ChangePassword(ctx, env.admin.ID, "wrong", "newpass123"); !model.IsInvalidCredentials(err) {
		t.Errorf("expected invalid credentials, got %v", err)
	}
}

func TestAuthListUsers(t *testing.T) {
	env := newTestEnv(t)
	users, err := env.svc.Auth.ListUsers(context.Background(), env.admin)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if len(users) < 2 {
		t.Errorf("expected >=2 users, got %d", len(users))
	}
	// 居民不可列用户。
	if _, err := env.svc.Auth.ListUsers(context.Background(), env.resident); !model.IsForbidden(err) {
		t.Errorf("expected forbidden, got %v", err)
	}
}
