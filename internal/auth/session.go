package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"go01-community-notice/internal/model"
)

// Session 一次登录会话。
type Session struct {
	Token     string
	UserID    string
	Username  string
	Role      model.UserRole
	ExpiresAt time.Time
	CreatedAt time.Time
}

// Expired 会话是否过期。
func (s Session) Expired() bool {
	return time.Now().After(s.ExpiresAt)
}

// ErrInvalidToken Token 无效或过期。
var ErrInvalidToken = errors.New("invalid or expired token")

// ErrUserDeleted 用户已被删除，禁止为其创建会话。
//
// 删除用户时先在 SessionManager 标记墓碑（MarkUserDeleted），再使既有会话失效。
// 登录流程在 Create 时检测墓碑并拒绝建会话，避免"删除接口已返回成功后，
// 仍在途的旧登录请求又签发新 token"的竞态。
var ErrUserDeleted = errors.New("user has been deleted")

// SessionManager 内存会话管理器。
//
// Token 为 crypto/rand 生成的高熵随机串。会话存在 map 中，带过期时间。
// 提供 lazy 清理：每次 Get 命中过期会话时移除并返回无效。
// 定时清理可由调用方通过 CleanupExpired 触发。
//
// tombstones 记录已被删除的用户 ID：Create 检测到墓碑即拒绝建会话，
// 与 MarkUserDeleted 的既有会话失效共同覆盖"删除与登录并发"的所有交错。
// 用户 ID 全局唯一且删除后不复用，墓碑无需清理。
type SessionManager struct {
	mu         sync.RWMutex
	sessions   map[string]Session
	tombstones map[string]struct{}
	now        func() time.Time
	tokenTTL   time.Duration
}

// NewSessionManager 创建会话管理器。tokenTTL 为会话有效期。
func NewSessionManager(tokenTTL time.Duration) *SessionManager {
	if tokenTTL <= 0 {
		tokenTTL = 24 * time.Hour
	}
	return &SessionManager{
		sessions:   make(map[string]Session),
		tombstones: make(map[string]struct{}),
		now:        time.Now,
		tokenTTL:   tokenTTL,
	}
}

// generateToken 生成随机 Token。
func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return model.TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// Create 为给定用户创建会话，返回 Token。
//
// 若用户已被 MarkUserDeleted 标记，拒绝创建并返回 ErrUserDeleted。
// 在写锁下原子地完成"墓碑检查 + 会话写入"，杜绝删除与登录并发时的交错。
func (sm *SessionManager) Create(u model.User) (string, error) {
	token, err := generateToken()
	if err != nil {
		return "", err
	}
	now := sm.now()
	sess := Session{
		Token:     token,
		UserID:    u.ID,
		Username:  u.Username,
		Role:      u.Role,
		CreatedAt: now,
		ExpiresAt: now.Add(sm.tokenTTL),
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.tombstones != nil {
		if _, deleted := sm.tombstones[u.ID]; deleted {
			return "", ErrUserDeleted
		}
	}
	sm.sessions[token] = sess
	return token, nil
}

// Get 查询会话，过期或不存在返回 ErrInvalidToken。
func (sm *SessionManager) Get(token string) (Session, error) {
	if token == "" {
		return Session{}, ErrInvalidToken
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sess, ok := sm.sessions[token]
	if !ok {
		return Session{}, ErrInvalidToken
	}
	if sess.Expired() {
		delete(sm.sessions, token)
		return Session{}, ErrInvalidToken
	}
	return sess, nil
}

// Invalidate 使会话失效（登出）。
func (sm *SessionManager) Invalidate(token string) {
	if token == "" {
		return
	}
	sm.mu.Lock()
	delete(sm.sessions, token)
	sm.mu.Unlock()
}

// CleanupExpired 清理所有过期会话，返回清理数量。
func (sm *SessionManager) CleanupExpired() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	count := 0
	for k, s := range sm.sessions {
		if s.Expired() {
			delete(sm.sessions, k)
			count++
		}
	}
	return count
}

// Count 当前活跃会话数（含可能过期但未清理的）。
func (sm *SessionManager) Count() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

// InvalidateByUser 使用户的所有会话失效（修改口令时调用）。
//
// 注意：删除用户应改用 MarkUserDeleted，后者额外写入墓碑以阻断并发登录。
func (sm *SessionManager) InvalidateByUser(userID string) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	count := 0
	for k, s := range sm.sessions {
		if s.UserID == userID {
			delete(sm.sessions, k)
			count++
		}
	}
	return count
}

// MarkUserDeleted 标记用户已删除：先写墓碑，再使既有会话失效，均在同一把锁下完成。
//
// 写墓碑在前、失效在后的顺序以及"持锁原子"保证了删除与登录并发时的正确性：
//   - 删除先于 Create：Create 检测到墓碑，拒绝建会话。
//   - 删除晚于 Create：失效遍历命中并清除刚创建的会话。
func (sm *SessionManager) MarkUserDeleted(userID string) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.tombstones == nil {
		sm.tombstones = make(map[string]struct{})
	}
	sm.tombstones[userID] = struct{}{}
	count := 0
	for k, s := range sm.sessions {
		if s.UserID == userID {
			delete(sm.sessions, k)
			count++
		}
	}
	return count
}
