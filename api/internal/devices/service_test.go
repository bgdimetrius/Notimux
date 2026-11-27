package devices

import (
	"context"
	"errors"
	"testing"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

type devicesDBStub struct {
	deviceIDs    []string
	deviceIDsErr error
	createID     string
	createErr    error
	createParams query.CreateDeviceParams
	getRow       query.GetDeviceRow
	getErr       error
	getParams    query.GetDeviceParams
	updateErr    error
	updateParams query.UpdateDeviceParams
	deleteErr    error
	deleteParams query.DeleteDeviceParams
}

func (stub *devicesDBStub) GetDeviceIds(context.Context, string) ([]string, error) {
	return stub.deviceIDs, stub.deviceIDsErr
}

func (stub *devicesDBStub) CountDevices(context.Context, string) (int32, error) { return 0, nil }

func (stub *devicesDBStub) CreateDevice(_ context.Context, params query.CreateDeviceParams) (string, error) {
	stub.createParams = params
	return stub.createID, stub.createErr
}

func (stub *devicesDBStub) UpdateDevice(_ context.Context, params query.UpdateDeviceParams) error {
	stub.updateParams = params
	return stub.updateErr
}

func (stub *devicesDBStub) GetDevice(_ context.Context, params query.GetDeviceParams) (query.GetDeviceRow, error) {
	stub.getParams = params
	return stub.getRow, stub.getErr
}

func (stub *devicesDBStub) DeleteDevice(_ context.Context, params query.DeleteDeviceParams) error {
	stub.deleteParams = params
	return stub.deleteErr
}

func testDevicesValidator() *Validator {
	return &Validator{
		MaxDeviceNameLength:  200,
		MaxDescriptionLength: 4000,
		MaxOSLength:          32,
		MaxPictureLength:     32,
		PicturePaths:         map[string]string{"picutre1": "assets/picutre1.png"},
		OSStore:              map[string]struct{}{"linux": {}},
	}
}

func newDevicesServiceForTest(db DbHandler, userID string) DevicesService {
	users := pkg.NewUserStore()
	users.Insert(userID)
	return NewAuthService(db, users, testDevicesValidator())
}

// TestDevicesServiceAddNewDevice verifies validated fields and the resolved picture path are persisted.
func TestDevicesServiceAddNewDevice(t *testing.T) {
	const userID = "user-1"
	db := &devicesDBStub{createID: "device-1"}
	service := newDevicesServiceForTest(db, userID)

	createdID, err := service.AddNewDevice(context.Background(), zap.NewNop(), userID, &newDeviceParams{
		Name: "Workstation", Description: "Build host", Picture: "picutre1", OS: "linux",
	})
	if err != nil {
		t.Fatalf("AddNewDevice() error = %v", err)
	}
	if createdID != "device-1" {
		t.Fatalf("AddNewDevice() ID = %q; want device-1", createdID)
	}
	want := query.CreateDeviceParams{
		UserID: userID, Name: "Workstation", Description: "Build host",
		Picture: "picutre1", PicturePath: "assets/picutre1.png", Os: "linux",
	}
	if db.createParams != want {
		t.Fatalf("CreateDevice() params = %#v; want %#v", db.createParams, want)
	}
}

// TestDevicesServiceAddNewDeviceClassifiesStorageFailure verifies repository failures retain both classifications.
func TestDevicesServiceAddNewDeviceClassifiesStorageFailure(t *testing.T) {
	storageErr := errors.New("database unavailable")
	service := newDevicesServiceForTest(&devicesDBStub{createErr: storageErr}, "user-1")

	_, err := service.AddNewDevice(context.Background(), zap.NewNop(), "user-1", &newDeviceParams{
		Name: "Workstation", Description: "Build host", Picture: "picutre1", OS: "linux",
	})
	if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
		t.Fatalf("AddNewDevice() error = %v; want ErrDb joined with storage failure", err)
	}
}

// TestDevicesServiceGetDevice verifies owner-scoped persistence data is mapped without loss.
func TestDevicesServiceGetDevice(t *testing.T) {
	const userID = "user-1"
	const deviceID = "device-1"
	db := &devicesDBStub{
		deviceIDs: []string{deviceID},
		getRow: query.GetDeviceRow{
			Name: "Workstation", Description: "Build host", Picture: "picutre1",
			PicturePath: "assets/picutre1.png", Os: "linux", ConnectedTo: []string{"app-1"},
		},
	}
	service := newDevicesServiceForTest(db, userID)

	got, err := service.GetDevice(context.Background(), zap.NewNop(), userID, deviceID)
	if err != nil {
		t.Fatalf("GetDevice() error = %v", err)
	}
	if got.Name != db.getRow.Name || got.Description != db.getRow.Description || got.Picture != db.getRow.Picture ||
		got.PicturePath != db.getRow.PicturePath || got.OS != db.getRow.Os || len(got.ConnectedTo) != 1 || got.ConnectedTo[0] != "app-1" {
		t.Fatalf("GetDevice() = %#v; want persisted device", got)
	}
	if db.getParams != (query.GetDeviceParams{UserID: userID, DeviceID: deviceID}) {
		t.Fatalf("GetDevice() params = %#v; want owner-scoped lookup", db.getParams)
	}
}

// TestDevicesServiceChangeDeviceInfo verifies partial updates include the picture path derived by the service.
func TestDevicesServiceChangeDeviceInfo(t *testing.T) {
	const userID = "user-1"
	const deviceID = "device-1"
	db := &devicesDBStub{deviceIDs: []string{deviceID}}
	service := newDevicesServiceForTest(db, userID)
	name := "Laptop"
	picture := "picutre1"

	if err := service.ChangeDeviceInfo(context.Background(), zap.NewNop(), userID, deviceID, changeDeviceParams{Name: &name, Picture: &picture}); err != nil {
		t.Fatalf("ChangeDeviceInfo() error = %v", err)
	}
	if db.updateParams.UserID != userID || db.updateParams.DeviceID != deviceID ||
		db.updateParams.Name == nil || *db.updateParams.Name != name ||
		db.updateParams.Picture == nil || *db.updateParams.Picture != picture ||
		db.updateParams.PicturePath == nil || *db.updateParams.PicturePath != "assets/picutre1.png" {
		t.Fatalf("UpdateDevice() params = %#v; want partial update with resolved picture path", db.updateParams)
	}
}

// TestDevicesServiceDeleteDevice verifies owner-scoped deletion and storage error classification.
func TestDevicesServiceDeleteDevice(t *testing.T) {
	storageErr := errors.New("database unavailable")
	db := &devicesDBStub{deviceIDs: []string{"device-1"}, deleteErr: storageErr}
	service := newDevicesServiceForTest(db, "user-1")

	err := service.DeleteDevice(context.Background(), zap.NewNop(), "user-1", "device-1")
	if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
		t.Fatalf("DeleteDevice() error = %v; want ErrDb joined with storage failure", err)
	}
	if db.deleteParams != (query.DeleteDeviceParams{UserID: "user-1", DeviceID: "device-1"}) {
		t.Fatalf("DeleteDevice() params = %#v; want owner-scoped deletion", db.deleteParams)
	}
}
