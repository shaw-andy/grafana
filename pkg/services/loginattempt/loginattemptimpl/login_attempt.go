package loginattemptimpl

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/services/loginattempt"
	"github.com/grafana/grafana/pkg/setting"
)

const loginAttemptsWindow = time.Minute * 5

func ProvideService(db db.DB, cfg *setting.Cfg, lock *serverlock.ServerLockService) *Service {
	return &Service{
		store:  &xormStore{db: db, now: time.Now},
		cfg:    cfg,
		lock:   lock,
		logger: log.New("login_attempt"),
	}
}

type Service struct {
	store     store
	cfg       *setting.Cfg
	lock      *serverlock.ServerLockService
	logger    log.Logger
	reserveMu sync.Mutex
}

func (s *Service) Run(ctx context.Context) error {
	// no need to run clean up job if it is disabled
	if s.cfg.DisableBruteForceLoginProtection {
		return nil
	}

	ticker := time.NewTicker(time.Minute * 10)
	for {
		select {
		case <-ticker.C:
			s.cleanup(ctx)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Service) Add(ctx context.Context, username, IPAddress string) error {
	if s.cfg.DisableBruteForceLoginProtection || (s.cfg.DisableUsernameLoginProtection && s.cfg.DisableIPAddressLoginProtection) {
		return nil
	}

	_, err := s.store.CreateLoginAttempt(ctx, CreateLoginAttemptCommand{
		Username:  strings.ToLower(username),
		IPAddress: IPAddress,
	})
	return err
}

// Reserve inserts the attempt before counting, so the count always includes
// every attempt that was kept before it. Any attempt allowed through has been
// counted by itself, which bounds the allowed attempts by the limit even when
// requests overlap across Grafana instances. The mutex only orders attempts
// within this instance so that the earliest ones are the ones allowed.
func (s *Service) Reserve(ctx context.Context, username, IPAddress string) (loginattempt.Reservation, error) {
	checkUsername := !s.cfg.DisableBruteForceLoginProtection && !s.cfg.DisableUsernameLoginProtection
	checkIPAddress := !s.cfg.DisableBruteForceLoginProtection && !s.cfg.DisableIPAddressLoginProtection
	if !checkUsername && !checkIPAddress {
		return loginattempt.Reservation{}, nil
	}

	s.reserveMu.Lock()
	defer s.reserveMu.Unlock()

	attempt, err := s.store.CreateLoginAttempt(ctx, CreateLoginAttemptCommand{
		Username:  strings.ToLower(username),
		IPAddress: IPAddress,
	})
	if err != nil {
		return loginattempt.Reservation{}, err
	}

	reservation := loginattempt.Reservation{AttemptID: attempt.Id}
	since := time.Now().Add(-loginAttemptsWindow)
	maxAttempts := s.cfg.BruteForceLoginProtectionMaxAttempts

	if checkUsername {
		count, err := s.store.GetUserLoginAttemptCount(ctx, GetUserLoginAttemptCountQuery{
			Username: strings.ToLower(username),
			Since:    since,
		})
		if err != nil {
			return loginattempt.Reservation{}, err
		}
		reservation.UsernameBlocked = count > maxAttempts
	}

	if checkIPAddress {
		count, err := s.store.GetIPLoginAttemptCount(ctx, GetIPLoginAttemptCountQuery{
			IPAddress: IPAddress,
			Since:     since,
		})
		if err != nil {
			return loginattempt.Reservation{}, err
		}
		reservation.IPAddressBlocked = count > maxAttempts
	}

	if reservation.UsernameBlocked || reservation.IPAddressBlocked {
		if err := s.store.DeleteLoginAttempt(ctx, attempt.Id); err != nil {
			return loginattempt.Reservation{}, err
		}
		reservation.AttemptID = 0
	}

	return reservation, nil
}

func (s *Service) Release(ctx context.Context, reservation loginattempt.Reservation) error {
	if reservation.AttemptID == 0 {
		return nil
	}
	return s.store.DeleteLoginAttempt(ctx, reservation.AttemptID)
}

func (s *Service) Reset(ctx context.Context, username string) error {
	return s.store.DeleteLoginAttempts(ctx, DeleteLoginAttemptsCommand{strings.ToLower(username)})
}

func (s *Service) Validate(ctx context.Context, username string) (bool, error) {
	if s.cfg.DisableBruteForceLoginProtection || s.cfg.DisableUsernameLoginProtection {
		return true, nil
	}

	loginAttemptCountQuery := GetUserLoginAttemptCountQuery{
		Username: strings.ToLower(username),
		Since:    time.Now().Add(-loginAttemptsWindow),
	}

	count, err := s.store.GetUserLoginAttemptCount(ctx, loginAttemptCountQuery)
	if err != nil {
		return false, err
	}

	if count >= s.cfg.BruteForceLoginProtectionMaxAttempts {
		return false, nil
	}

	return true, nil
}

func (s *Service) ValidateIPAddress(ctx context.Context, IPAddress string) (bool, error) {
	if s.cfg.DisableBruteForceLoginProtection || s.cfg.DisableIPAddressLoginProtection {
		return true, nil
	}

	loginAttemptCountQuery := GetIPLoginAttemptCountQuery{
		IPAddress: IPAddress,
		Since:     time.Now().Add(-loginAttemptsWindow),
	}

	count, err := s.store.GetIPLoginAttemptCount(ctx, loginAttemptCountQuery)
	if err != nil {
		return false, err
	}

	if count >= s.cfg.BruteForceLoginProtectionMaxAttempts {
		return false, nil
	}

	return true, nil
}

func (s *Service) cleanup(ctx context.Context) {
	err := s.lock.LockAndExecute(ctx, "delete old login attempts", time.Minute*10, func(context.Context) {
		cmd := DeleteOldLoginAttemptsCommand{
			OlderThan: time.Now().Add(time.Minute * -10),
		}
		if deletedLogs, err := s.store.DeleteOldLoginAttempts(ctx, cmd); err != nil {
			s.logger.Error("Problem deleting expired login attempts", "error", err.Error())
		} else {
			s.logger.Debug("Deleted expired login attempts", "rows affected", deletedLogs)
		}
	})

	if err != nil {
		s.logger.Error("Failed to lock and execute cleanup of old login attempts", "error", err)
	}
}
