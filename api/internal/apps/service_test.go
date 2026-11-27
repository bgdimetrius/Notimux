package apps

import (
	"context"
	"errors"
	"testing"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

type appsDBStub struct {
	createID     string
	createErr    error
	createParams query.CreateAppParams
	getRow       query.GetAppRow
	getErr       error
	getParams    query.GetAppParams
	updateErr    error
	updateParams query.UpdateAppParams
	deleteErr    error
	deleteParams query.DeleteAppParams
}

func (stub *appsDBStub) CreateApp(_ context.Context, params query.CreateAppParams) (string, error) {
	stub.createParams = params
	return stub.createID, stub.createErr
}

func (stub *appsDBStub) UpdateApp(_ context.Context, params query.UpdateAppParams) error {
	stub.updateParams = params
	return stub.updateErr
}

func (stub *appsDBStub) GetApp(_ context.Context, params query.GetAppParams) (query.GetAppRow, error) {
	stub.getParams = params
	return stub.getRow, stub.getErr
}

func (stub *appsDBStub) DeleteApp(_ context.Context, params query.DeleteAppParams) error {
	stub.deleteParams = params
	return stub.deleteErr
}

func (stub *appsDBStub) CountApps(context.Context, string) (int32, error) {
	return 0, nil
}

func testAppsValidator() *Validator {
	return &Validator{
		AvatarPaths:          map[string]string{"picutre1": "assets/picutre1.png"},
		MaxAppNameLength:     200,
		MaxDescriptionLength: 4000,
		MaxAvatarLength:      32,
	}
}

func newAppsServiceForTest(db DbHandler, userID string, appIDs ...string) (AppsService, *pkg.AppIDsStore) {
	users := pkg.NewUserStore()
	users.Insert(userID)
	store := pkg.NewAppIDsStore()
	store.Add(userID, appIDs)
	return NewAppsService(db, users, store, testAppsValidator()), store
}

// TestAppsServiceCreateNewApp verifies persistence values, returned identity, and cache publication.
func TestAppsServiceCreateNewApp(t *testing.T) {
	const userID = "user-1"
	const appID = "app-1"
	db := &appsDBStub{createID: appID}
	service, appIDs := newAppsServiceForTest(db, userID)

	createdID, err := service.CreateNewApp(context.Background(), zap.NewNop(), userID, newAppParams{
		Appname:     "Status Dashboard",
		Avatar:      "picutre1",
		Description: "Production alerts",
	})
	if err != nil {
		t.Fatalf("CreateNewApp() error = %v", err)
	}
	if createdID != appID {
		t.Fatalf("CreateNewApp() ID = %q; want %q", createdID, appID)
	}
	want := query.CreateAppParams{
		UserID:      userID,
		Name:        "Status Dashboard",
		Avatar:      "picutre1",
		AvatarPath:  "assets/picutre1.png",
		Description: "Production alerts",
	}
	if db.createParams != want {
		t.Fatalf("CreateApp() params = %#v; want %#v", db.createParams, want)
	}
	if !appIDs.Contains(userID, appID) {
		t.Fatal("created application was not published to the application cache")
	}
}

// TestAppsServiceCreateNewAppKeepsCacheUnchangedOnFailure verifies failed persistence is classified and not cached.
func TestAppsServiceCreateNewAppKeepsCacheUnchangedOnFailure(t *testing.T) {
	const userID = "user-1"
	storageErr := errors.New("database unavailable")
	db := &appsDBStub{createID: "app-1", createErr: storageErr}
	service, appIDs := newAppsServiceForTest(db, userID)

	_, err := service.CreateNewApp(context.Background(), zap.NewNop(), userID, newAppParams{
		Appname:     "Status Dashboard",
		Avatar:      "picutre1",
		Description: "Production alerts",
	})
	if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
		t.Fatalf("CreateNewApp() error = %v; want ErrDb joined with storage failure", err)
	}
	if appIDs.Contains(userID, "app-1") {
		t.Fatal("failed application creation mutated the application cache")
	}
}

// TestAppsServiceGetApp verifies the owner-scoped persisted representation is returned.
func TestAppsServiceGetApp(t *testing.T) {
	const userID = "user-1"
	const appID = "app-1"
	db := &appsDBStub{getRow: query.GetAppRow{
		Appname:     "Status Dashboard",
		Avatar:      "picutre1",
		AvatarPath:  "assets/picutre1.png",
		Description: "Production alerts",
		ClientIds:   []string{"device-1"},
	}}
	service, _ := newAppsServiceForTest(db, userID, appID)

	got, err := service.GetApp(context.Background(), zap.NewNop(), userID, appID)
	if err != nil {
		t.Fatalf("GetApp() error = %v", err)
	}
	if got.OwnerId != userID || got.Appname != db.getRow.Appname || got.Avatar != db.getRow.Avatar ||
		got.AvatarPath != db.getRow.AvatarPath || got.Description != db.getRow.Description ||
		len(got.ClientIds) != 1 || got.ClientIds[0] != "device-1" {
		t.Fatalf("GetApp() = %#v; want persisted app owned by %q", got, userID)
	}
	if db.getParams != (query.GetAppParams{UserID: userID, AppID: appID}) {
		t.Fatalf("GetApp() params = %#v; want owner-scoped lookup", db.getParams)
	}
}

// TestAppsServiceChangeApp verifies supplied fields and resolved avatar path are persisted.
func TestAppsServiceChangeApp(t *testing.T) {
	const userID = "user-1"
	const appID = "app-1"
	db := &appsDBStub{}
	service, _ := newAppsServiceForTest(db, userID, appID)
	name := "Updated Dashboard"
	avatar := "picutre1"

	err := service.ChangeApp(context.Background(), zap.NewNop(), userID, appID, changeAppParams{
		Appname: &name,
		Avatar:  &avatar,
	})
	if err != nil {
		t.Fatalf("ChangeApp() error = %v", err)
	}
	if db.updateParams.UserID != userID || db.updateParams.AppID != appID ||
		db.updateParams.Name == nil || *db.updateParams.Name != name ||
		db.updateParams.Avatar == nil || *db.updateParams.Avatar != avatar ||
		db.updateParams.AvatarPath == nil || *db.updateParams.AvatarPath != "assets/picutre1.png" {
		t.Fatalf("UpdateApp() params = %#v; want supplied patch with resolved avatar path", db.updateParams)
	}
}

// TestAppsServiceDeleteApp verifies cache removal occurs only after persistence succeeds.
func TestAppsServiceDeleteApp(t *testing.T) {
	storageErr := errors.New("database unavailable")
	tests := []struct {
		name       string
		deleteErr  error
		wantErr    bool
		wantCached bool
	}{
		{name: "successful deletion", wantCached: false},
		{name: "storage failure", deleteErr: storageErr, wantErr: true, wantCached: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const userID = "user-1"
			const appID = "app-1"
			db := &appsDBStub{deleteErr: test.deleteErr}
			service, appIDs := newAppsServiceForTest(db, userID, appID, "app-2")

			err := service.DeleteApp(context.Background(), zap.NewNop(), userID, appID)
			if test.wantErr {
				if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
					t.Fatalf("DeleteApp() error = %v; want ErrDb joined with storage failure", err)
				}
			} else if err != nil {
				t.Fatalf("DeleteApp() error = %v", err)
			}
			if got := appIDs.Contains(userID, appID); got != test.wantCached {
				t.Fatalf("deleted app cached = %t; want %t", got, test.wantCached)
			}
			if !appIDs.Contains(userID, "app-2") {
				t.Fatal("deleting one application removed another application")
			}
		})
	}
}
