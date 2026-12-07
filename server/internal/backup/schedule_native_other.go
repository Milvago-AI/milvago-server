//go:build !linux

package backup

import "context"

type nativeScheduleExecutor struct{}

func (nativeScheduleExecutor) Backup(context.Context, scheduleWork, string) (string, error) {
	return "", ErrMaterial
}

func (nativeScheduleExecutor) Verify(context.Context, int, int64) error { return ErrMaterial }

func (nativeScheduleExecutor) InspectInitial(context.Context, int, int64) (initialBackupSnapshot, error) {
	return initialBackupSnapshot{}, ErrMaterial
}

func (nativeScheduleExecutor) VerifyInitial(context.Context, initialBackupSnapshot) error {
	return ErrMaterial
}

func (nativeScheduleExecutor) CheckArchives(context.Context) error { return ErrMaterial }
