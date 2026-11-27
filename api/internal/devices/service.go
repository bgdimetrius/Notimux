package devices

import (
	"context"
	"errors"
	"slices"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

func (dp *newDeviceParams) validate(v *Validator) error {
	if dp.Name == "" || dp.Description == "" || dp.OS == "" || dp.Picture == "" {
		return ErrIllegalSymbols
	}
	if v.MaxOSLength < len(dp.OS) {
		return ErrOSLength
	}
	if v.MaxDeviceNameLength < len(dp.Name) {
		return ErrNameLength
	}
	if v.MaxDescriptionLength < len(dp.Description) {
		return ErrDescriptionLength
	}
	if v.MaxPictureLength < len(dp.Picture) {
		return ErrPictureLength
	}

	_, ok := v.OSStore[dp.OS]
	if !ok {
		return ErrUnknownOS
	}
	picturePath, ok := v.PicturePaths[dp.Picture]
	if !ok || picturePath == "" {
		return ErrUnknownPicture
	}
	return nil
}

func (dp *changeDeviceParams) validate(v *Validator) error {
	if dp.Name == nil && dp.Description == nil && dp.OS == nil && dp.Picture == nil {
		return ErrNothingToChange
	}

	if dp.Name != nil {
		name := *dp.Name
		if name == "" {
			return ErrIllegalSymbols
		}
		if v.MaxDeviceNameLength < len(name) {
			return ErrNameLength
		}
	}
	if dp.Description != nil {
		desc := *dp.Description
		if desc == "" {
			return ErrIllegalSymbols
		}
		if v.MaxDescriptionLength < len(desc) {
			return ErrDescriptionLength
		}
	}
	if dp.OS != nil {
		os := *dp.OS
		if os == "" {
			return ErrIllegalSymbols
		}
		if v.MaxOSLength < len(os) {
			return ErrOSLength
		}
		_, ok := v.OSStore[os]
		if !ok {
			return ErrUnknownOS
		}
	}
	if dp.Picture != nil {
		pic := *dp.Picture
		if pic == "" {
			return ErrIllegalSymbols
		}
		if v.MaxPictureLength < len(pic) {
			return ErrPictureLength
		}
		picturePath, ok := v.PicturePaths[pic]
		if !ok || picturePath == "" {
			return ErrUnknownPicture
		}
	}
	return nil
}

func validateDeviceId(ctx context.Context, db DbHandler, userId, deviceId string) error {
	deviceIds, err := db.GetDeviceIds(ctx, userId)
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !slices.Contains(deviceIds, deviceId) {
		return ErrUnknownDevice
	}
	return nil
}

// AddNewDevice requires non-nil ctx, log, and params plus a userId present in the
// user cache. All device fields must be non-empty, fit Validator's byte limits,
// and use configured picture and OS values; violations panic.
func (ds *devService) AddNewDevice(ctx context.Context, log *zap.Logger, userId string, params *newDeviceParams) (string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(ds.userStore, userId, "userId is unknown")
	pkg.IsNil(params, "params param is nil")
	pkg.IsError(params.validate(ds.val), "params params is invalid")

	deviceId, err := ds.db.CreateDevice(ctx, query.CreateDeviceParams{
		UserID:      userId,
		Name:        params.Name,
		Picture:     params.Picture,
		PicturePath: ds.val.PicturePaths[params.Picture],
		Description: params.Description,
		Os:          params.OS,
	})
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}

	return deviceId, nil
}

// GetDevice requires non-nil ctx and log, a cached userId, and a deviceId present
// in that user's repository result; violations panic.
func (ds *devService) GetDevice(ctx context.Context, log *zap.Logger, userId, deviceId string) (*deviceParams, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(ds.userStore, userId, "userId is unknown")
	pkg.IsError(validateDeviceId(ctx, ds.db, userId, deviceId), "deviceId is unknown")

	deviceInfo, err := ds.db.GetDevice(ctx, query.GetDeviceParams{
		UserID:   userId,
		DeviceID: deviceId,
	})
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	return &deviceParams{
		newDeviceParams: newDeviceParams{
			Name:        deviceInfo.Name,
			Description: deviceInfo.Description,
			Picture:     deviceInfo.Picture,
			OS:          deviceInfo.Os,
		},
		PicturePath: deviceInfo.PicturePath,
		ConnectedTo: deviceInfo.ConnectedTo,
	}, nil
}

// ChangeDeviceInfo has GetDevice's ownership requirements. params must set at
// least one field; supplied values must be non-empty and valid under Validator.
// Invalid trusted arguments panic.
func (ds *devService) ChangeDeviceInfo(ctx context.Context, log *zap.Logger, userId, deviceId string, params changeDeviceParams) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(ds.userStore, userId, "userId is unknown")
	pkg.IsError(validateDeviceId(ctx, ds.db, userId, deviceId), "deviceId is unknown")
	pkg.IsNil(params, "params param is nil")
	pkg.IsError(params.validate(ds.val), "params params is invalid")

	var picturePath *string
	if params.Picture != nil {
		path := ds.val.PicturePaths[*params.Picture]
		picturePath = &path
	}

	err := ds.db.UpdateDevice(ctx, query.UpdateDeviceParams{
		UserID:      userId,
		DeviceID:    deviceId,
		Name:        params.Name,
		Picture:     params.Picture,
		PicturePath: picturePath,
		Description: params.Description,
		Os:          params.OS,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	return nil
}

// DeleteDevice requires non-nil ctx and log, a cached userId, and a deviceId
// present in that user's repository result; violations panic.
func (ds *devService) DeleteDevice(ctx context.Context, log *zap.Logger, userId, deviceId string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(ds.userStore, userId, "userId is unknown")
	pkg.IsError(validateDeviceId(ctx, ds.db, userId, deviceId), "deviceId is unknown")

	err := ds.db.DeleteDevice(ctx, query.DeleteDeviceParams{
		UserID:   userId,
		DeviceID: deviceId,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	return nil
}
