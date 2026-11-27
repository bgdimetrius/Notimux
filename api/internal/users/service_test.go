package users

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	emailpkg "github.com/bgdimetrius/Notimux/pkg/email"
	"go.uber.org/zap"
)

type usersDBStub struct {
	getRow        query.GetUserRow
	getErr        error
	updateParams  query.UpdateUserParams
	updateErr     error
	available     bool
	availableErr  error
	availableArgs query.IsEmailAvailableParams
	saveParams    query.SaveEmailChangeParams
	saveErr       error
	confirmRow    query.ConfirmEmailChangeRow
	confirmErr    error
	confirmParams query.ConfirmEmailChangeParams
	deleteErr     error
	deletedUserID string
}

func (stub *usersDBStub) GetUser(context.Context, string) (query.GetUserRow, error) {
	return stub.getRow, stub.getErr
}

func (stub *usersDBStub) UpdateUser(_ context.Context, params query.UpdateUserParams) error {
	stub.updateParams = params
	return stub.updateErr
}

func (stub *usersDBStub) IsEmailAvailable(_ context.Context, params query.IsEmailAvailableParams) (bool, error) {
	stub.availableArgs = params
	return stub.available, stub.availableErr
}

func (stub *usersDBStub) SaveEmailChange(_ context.Context, params query.SaveEmailChangeParams) error {
	stub.saveParams = params
	return stub.saveErr
}

func (stub *usersDBStub) ConfirmEmailChange(_ context.Context, params query.ConfirmEmailChangeParams) (query.ConfirmEmailChangeRow, error) {
	stub.confirmParams = params
	return stub.confirmRow, stub.confirmErr
}

func (stub *usersDBStub) DeleteUser(_ context.Context, userID string) error {
	stub.deletedUserID = userID
	return stub.deleteErr
}

type emailSenderStub struct {
	email   string
	purpose string
	code    string
	err     error
	calls   int
}

func (stub *emailSenderStub) SendConfirmationCode(_ context.Context, email, purpose, code string) error {
	stub.email = email
	stub.purpose = purpose
	stub.code = code
	stub.calls++
	return stub.err
}

func testUsersValidator() *Validator {
	return &Validator{
		MaxNameLength: 100, MaxEmailLength: 320, MaxPictureLength: 32,
		PicturePaths: map[string]string{"picutre1": "assets/picutre1.png", "picutre2": "assets/picutre2.png"},
	}
}

func newUsersServiceForTest(db DbHandler, sender EmailSender, userID string) (UsersService, *pkg.UserStore) {
	users := pkg.NewUserStore()
	users.Insert(userID)
	service := NewUsersService(db, sender, users, testUsersValidator(), Config{
		EmailChangeSecret: "0123456789abcdef0123456789abcdef",
		EmailChangeTTL:    time.Hour,
		MaxCodeAttempts:   3,
	})
	return service, users
}

// TestUsersServiceGetUser verifies the persisted public profile is mapped without loss.
func TestUsersServiceGetUser(t *testing.T) {
	db := &usersDBStub{getRow: query.GetUserRow{
		ID: "user-1", Name: "Reader", Email: "reader@example.com", Picture: "picutre1", Provider: "email",
	}}
	service, _ := newUsersServiceForTest(db, &emailSenderStub{}, "user-1")

	got, err := service.GetUser(context.Background(), zap.NewNop(), "user-1")
	if err != nil {
		t.Fatalf("GetUser() error = %v", err)
	}
	if got.Id != db.getRow.ID || got.Name != db.getRow.Name || got.Email != db.getRow.Email ||
		got.Picture != db.getRow.Picture || got.Provider != db.getRow.Provider {
		t.Fatalf("GetUser() = %#v; want persisted profile", got)
	}
}

// TestUsersServiceGetUserClassifiesStorageFailure verifies repository errors retain their original and public classifications.
func TestUsersServiceGetUserClassifiesStorageFailure(t *testing.T) {
	storageErr := errors.New("database unavailable")
	service, _ := newUsersServiceForTest(&usersDBStub{getErr: storageErr}, &emailSenderStub{}, "user-1")

	_, err := service.GetUser(context.Background(), zap.NewNop(), "user-1")
	if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
		t.Fatalf("GetUser() error = %v; want ErrDb joined with storage failure", err)
	}
}

// TestUsersServiceChangeUserInfo verifies profile fields and the resolved picture path are persisted.
func TestUsersServiceChangeUserInfo(t *testing.T) {
	db := &usersDBStub{}
	service, _ := newUsersServiceForTest(db, &emailSenderStub{}, "user-1")
	name := "Updated Reader"
	picture := "picutre2"

	err := service.ChangeUserInfo(context.Background(), zap.NewNop(), "user-1", changeUserParams{Name: &name, Picture: &picture})
	if err != nil {
		t.Fatalf("ChangeUserInfo() error = %v", err)
	}
	if db.updateParams.UserID != "user-1" || db.updateParams.Name == nil || *db.updateParams.Name != name ||
		db.updateParams.Picture == nil || *db.updateParams.Picture != picture ||
		db.updateParams.PicturePath == nil || *db.updateParams.PicturePath != "assets/picutre2.png" {
		t.Fatalf("UpdateUser() params = %#v; want partial profile update with resolved picture path", db.updateParams)
	}
}

// TestUsersServiceEmailChangeWorkflow verifies normalization, challenge policy, delivery purpose, and confirmation use the same code.
func TestUsersServiceEmailChangeWorkflow(t *testing.T) {
	db := &usersDBStub{
		getRow:     query.GetUserRow{Email: "reader@example.com"},
		available:  true,
		confirmRow: query.ConfirmEmailChangeRow{Confirmed: true, Available: true},
	}
	sender := &emailSenderStub{}
	service, _ := newUsersServiceForTest(db, sender, "user-1")
	email := "  NEW@example.com "
	started := time.Now()

	if err := service.ChangeUserInfo(context.Background(), zap.NewNop(), "user-1", changeUserParams{Email: &email}); err != nil {
		t.Fatalf("ChangeUserInfo() error = %v", err)
	}
	if sender.calls != 1 || sender.email != "new@example.com" || sender.purpose != emailpkg.PurposeEmailChange {
		t.Fatalf("email delivery = (%d, %q, %q); want one normalized email-change delivery", sender.calls, sender.email, sender.purpose)
	}
	if len(sender.code) != 6 {
		t.Fatalf("confirmation code = %q; want six decimal digits", sender.code)
	}
	for _, digit := range sender.code {
		if digit < '0' || digit > '9' {
			t.Fatalf("confirmation code = %q; want six decimal digits", sender.code)
		}
	}
	if db.availableArgs != (query.IsEmailAvailableParams{UserID: "user-1", Email: "new@example.com"}) {
		t.Fatalf("IsEmailAvailable() params = %#v; want normalized candidate", db.availableArgs)
	}
	if db.saveParams.UserID != "user-1" || db.saveParams.Email != "new@example.com" || db.saveParams.MaxAttempts != 3 ||
		db.saveParams.ExpiresAt.Before(started.Add(59*time.Minute)) || db.saveParams.ExpiresAt.After(time.Now().Add(61*time.Minute)) {
		t.Fatalf("SaveEmailChange() params = %#v; want configured challenge policy", db.saveParams)
	}

	err := service.ConfirmEmailChange(context.Background(), zap.NewNop(), "user-1", emailCodeParams{
		Email: " NEW@example.com ", Code: sender.code,
	})
	if err != nil {
		t.Fatalf("ConfirmEmailChange() error = %v", err)
	}
	if db.confirmParams.UserID != "user-1" || db.confirmParams.Email != "new@example.com" ||
		db.confirmParams.CodeHash != db.saveParams.CodeHash {
		t.Fatalf("ConfirmEmailChange() params = %#v; want saved normalized challenge", db.confirmParams)
	}
}

// TestUsersServiceEmailChangeClassifiesFailures verifies conflicts and delivery failures remain distinguishable.
func TestUsersServiceEmailChangeClassifiesFailures(t *testing.T) {
	deliveryErr := errors.New("provider unavailable")
	tests := []struct {
		name      string
		available bool
		sendErr   error
		wantErr   error
		wantCause error
	}{
		{name: "email conflict", wantErr: ErrEmailConflict},
		{name: "delivery failure", available: true, sendErr: deliveryErr, wantErr: ErrEmailSend, wantCause: deliveryErr},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := &usersDBStub{getRow: query.GetUserRow{Email: "reader@example.com"}, available: test.available}
			sender := &emailSenderStub{err: test.sendErr}
			service, _ := newUsersServiceForTest(db, sender, "user-1")
			email := "new@example.com"

			err := service.ChangeUserInfo(context.Background(), zap.NewNop(), "user-1", changeUserParams{Email: &email})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("ChangeUserInfo() error = %v; want %v", err, test.wantErr)
			}
			if test.wantCause != nil && !errors.Is(err, test.wantCause) {
				t.Fatalf("ChangeUserInfo() error = %v; want underlying delivery error", err)
			}
			if !test.available && (db.saveParams.UserID != "" || sender.calls != 0) {
				t.Fatal("conflicting email created or delivered a confirmation challenge")
			}
		})
	}
}

// TestUsersServiceConfirmEmailChangeClassifiesFailures verifies unavailable emails, invalid codes, and storage errors remain distinguishable.
func TestUsersServiceConfirmEmailChangeClassifiesFailures(t *testing.T) {
	storageErr := errors.New("database unavailable")
	tests := []struct {
		name      string
		row       query.ConfirmEmailChangeRow
		dbErr     error
		wantErr   error
		wantCause error
	}{
		{name: "email conflict", row: query.ConfirmEmailChangeRow{Confirmed: false, Available: false}, wantErr: ErrEmailConflict},
		{name: "invalid code", row: query.ConfirmEmailChangeRow{Confirmed: false, Available: true}, wantErr: ErrInvalidCode},
		{name: "storage failure", dbErr: storageErr, wantErr: ErrDb, wantCause: storageErr},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := &usersDBStub{confirmRow: test.row, confirmErr: test.dbErr}
			service, _ := newUsersServiceForTest(db, &emailSenderStub{}, "user-1")

			err := service.ConfirmEmailChange(context.Background(), zap.NewNop(), "user-1", emailCodeParams{
				Email: "new@example.com", Code: "123456",
			})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("ConfirmEmailChange() error = %v; want %v", err, test.wantErr)
			}
			if test.wantCause != nil && !errors.Is(err, test.wantCause) {
				t.Fatalf("ConfirmEmailChange() error = %v; want underlying storage error", err)
			}
		})
	}
}

// TestUsersServiceDeleteUser verifies the cache is cleared only after persistence succeeds.
func TestUsersServiceDeleteUser(t *testing.T) {
	storageErr := errors.New("database unavailable")
	tests := []struct {
		name       string
		deleteErr  error
		wantErr    bool
		wantCached bool
	}{
		{name: "successful deletion"},
		{name: "storage failure", deleteErr: storageErr, wantErr: true, wantCached: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := &usersDBStub{deleteErr: test.deleteErr}
			service, users := newUsersServiceForTest(db, &emailSenderStub{}, "user-1")

			err := service.DeleteUser(context.Background(), zap.NewNop(), "user-1")
			if test.wantErr {
				if !errors.Is(err, ErrDb) || !errors.Is(err, storageErr) {
					t.Fatalf("DeleteUser() error = %v; want ErrDb joined with storage failure", err)
				}
			} else if err != nil {
				t.Fatalf("DeleteUser() error = %v", err)
			}
			if db.deletedUserID != "user-1" {
				t.Fatalf("DeleteUser() repository user ID = %q; want user-1", db.deletedUserID)
			}
			if got := users.Contains("user-1"); got != test.wantCached {
				t.Fatalf("user cached after deletion = %t; want %t", got, test.wantCached)
			}
		})
	}
}
