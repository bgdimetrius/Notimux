package apps

import (
	"context"
	"errors"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

func (nap *newAppParams) validate(val *Validator) error {
	if nap.Appname == "" || nap.Description == "" || nap.Avatar == "" {
		return ErrNotEnoughData
	}

	if val.MaxAppNameLength < len(nap.Appname) {
		return ErrAppNameLength
	}
	if val.MaxDescriptionLength < len(nap.Description) {
		return ErrDescLength
	}
	if val.MaxAvatarLength < len(nap.Avatar) {
		return ErrAvatarLength
	}
	avatarPath, ok := val.AvatarPaths[nap.Avatar]
	if !ok || avatarPath == "" {
		return ErrUnknownAvatar
	}
	return nil
}

func (cap changeAppParams) validate(val *Validator) error {
	if cap.Appname == nil && cap.Avatar == nil && cap.Description == nil {
		return ErrNothingToChange
	}
	if cap.Appname != nil {
		name := *cap.Appname
		if name == "" {
			return ErrNotEnoughData
		}
		if val.MaxAppNameLength < len(name) {
			return ErrAppNameLength
		}
	}
	if cap.Avatar != nil {
		av := *cap.Avatar
		if av == "" {
			return ErrNotEnoughData
		}
		if val.MaxAvatarLength < len(av) {
			return ErrAvatarLength
		}
		avatarPath, ok := val.AvatarPaths[av]
		if !ok || avatarPath == "" {
			return ErrUnknownAvatar
		}
	}
	if cap.Description != nil {
		desc := *cap.Description
		if desc == "" {
			return ErrNotEnoughData
		}
		if val.MaxDescriptionLength < len(desc) {
			return ErrDescLength
		}
	}
	return nil
}

// CreateNewApp requires non-nil ctx and log, a userId present in the process-local
// user cache, and non-empty app fields within Validator's byte limits. app.Avatar
// must exist in AvatarPaths. Invalid trusted arguments cause a panic.
func (as *appsService) CreateNewApp(ctx context.Context, log *zap.Logger, userId string, app newAppParams) (string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	pkg.IsError(app.validate(as.val), "app param is invalid")

	newAppId, err := as.db.CreateApp(ctx, query.CreateAppParams{
		UserID:      userId,
		Name:        app.Appname,
		Avatar:      app.Avatar,
		AvatarPath:  as.val.AvatarPaths[app.Avatar],
		Description: app.Description,
	})
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}

	appIds := as.appIDs.Get(userId)
	as.appIDs.Add(userId, append(appIds, newAppId))
	return newAppId, nil
}

// GetApp requires non-nil ctx and log, a cached userId, and an appId associated
// with userId in the application cache; violations panic.
func (as *appsService) GetApp(ctx context.Context, log *zap.Logger, userId, appId string) (*appInfo, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	pkg.IsAppIdValidInM(as.appIDs, userId, appId, "app id is unknown")

	appInfoQuery, err := as.db.GetApp(ctx, query.GetAppParams{UserID: userId, AppID: appId})
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	return &appInfo{
		Appname:     appInfoQuery.Appname,
		Avatar:      appInfoQuery.Avatar,
		AvatarPath:  appInfoQuery.AvatarPath,
		Description: appInfoQuery.Description,
		OwnerId:     userId,
		ClientIds:   appInfoQuery.ClientIds,
	}, nil
}

// ChangeApp has GetApp's ownership requirements. app must contain at least one
// field; every supplied field must be non-empty and within Validator's byte
// limits, and a supplied avatar must exist in AvatarPaths. Violations panic.
func (as *appsService) ChangeApp(ctx context.Context, log *zap.Logger, userId, appId string, app changeAppParams) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	pkg.IsAppIdValidInM(as.appIDs, userId, appId, "app id is unknown")
	pkg.IsError(app.validate(as.val), "app param is invalid")

	var avatarPath *string
	if app.Avatar != nil {
		path := as.val.AvatarPaths[*app.Avatar]
		avatarPath = &path
	}

	err := as.db.UpdateApp(ctx, query.UpdateAppParams{
		UserID:      userId,
		AppID:       appId,
		Name:        app.Appname,
		Avatar:      app.Avatar,
		AvatarPath:  avatarPath,
		Description: app.Description,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}

	return nil
}

// DeleteApp requires non-nil ctx and log, a cached userId, and a cached appId
// associated with that user; violations panic.
func (as *appsService) DeleteApp(ctx context.Context, log *zap.Logger, userId, appId string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	pkg.IsAppIdValidInM(as.appIDs, userId, appId, "app id is unknown")

	err := as.db.DeleteApp(ctx, query.DeleteAppParams{UserID: userId, AppID: appId})
	if err != nil {
		return errors.Join(ErrDb, err)
	}

	appIds := as.appIDs.Get(userId)
	newAppIds := make([]string, 0, len(appIds)-1)
	for _, ai := range appIds {
		if ai != appId {
			newAppIds = append(newAppIds, ai)
		}
	}

	// The cache exposes set replacement rather than single-ID removal, so rebuild
	// the user's membership only after the database deletion succeeds.
	as.appIDs.Delete(userId)
	if len(newAppIds) > 0 {
		as.appIDs.Add(userId, newAppIds)
	}

	return nil
}
