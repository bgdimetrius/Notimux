package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"go.uber.org/zap"
)

func formatMsg(typeOfMsg, msg string) (json.RawMessage, error) {
	encoded, err := sonic.Marshal(alertMessage{Type: typeOfMsg, Message: msg})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func write(c *pkg.Client, msg json.RawMessage) {
	select {
	case c.Write <- msg:
	case <-c.Done:
	}
}

func trySendToAll(clients []*pkg.Client, roles, appIds []string, msg json.RawMessage) bool {
	cond := len(roles) == 0 && len(appIds) == 0
	if cond {
		for _, c := range clients {
			write(c, msg)
		}
	}
	return cond
}

func trySendToAllRolesSpecifiedAppIds(clients []*pkg.Client, roles, appIds []string, msg json.RawMessage) bool {
	cond := len(roles) == 0 && len(appIds) > 0
	if cond {
		// An empty role list is a wildcard; application membership alone selects recipients.
		for _, c := range clients {
			for _, appId := range appIds {
				if slices.Contains(c.AppIds, appId) {
					write(c, msg)
				}
			}
		}
	}
	return cond
}

func trySendToSpecifiedRolesAllAppIds(clients []*pkg.Client, roles, appIds []string, msg json.RawMessage) bool {
	cond := len(roles) > 0 && len(appIds) == 0
	if cond {
		// An empty application list is a wildcard; role membership alone selects recipients.
		for _, c := range clients {
			for _, role := range roles {
				if slices.Contains(c.Roles, role) {
					write(c, msg)
				}
			}
		}
	}
	return cond
}

func trySendToSpecifiedRolesSpecifiedAppIds(clients []*pkg.Client, roles, appIds []string, msg json.RawMessage) bool {
	cond := len(roles) > 0 && len(appIds) > 0
	if cond {
		// With both filters present, a recipient must match a role and an application.
		for _, c := range clients {
			for _, role := range roles {
				for _, appId := range appIds {
					if slices.Contains(c.Roles, role) && slices.Contains(c.AppIds, appId) {
						write(c, msg)
					}
				}
			}
		}
	}
	return cond
}

// SendAlert requires non-nil ctx and log, a trimmed userId within Validator's
// configured bounds and present in the user cache, and a request whose message,
// optional type, roles, app IDs, and filter counts satisfy Validator. Referenced
// types, roles, and app IDs must belong to userId. Invalid arguments panic.
func (as *apiService) SendAlert(ctx context.Context, log *zap.Logger, userId string, saReq sendAlertReq) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	if length := len(strings.TrimSpace(userId)); length < as.val.MinUserIdLength || length > as.val.MaxUserIdLength {
		panic("userId param is invalid")
	}
	pkg.IsError(saReq.validate(as.val, &rules{
		AllowedRoleLength:    as.allowedRoleLength,
		AllowedTypeLength:    as.allowedMessageTypeLength,
		AllowedMessageLength: as.allowedMessageLength,
		AllowedAppLength:     as.allowedAppLength,
		Roles:                as.roles,
		Types:                as.types,
		AppIDs:               as.appIDs,
	}, userId), "saReq param is invalid")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	err := as.entitlements.ConsumeAlert(ctx, log, userId, 1, time.Now())
	if err != nil {
		if errors.Is(err, entitlements.ErrAlertLimit) || errors.Is(err, entitlements.ErrInactivePlan) {
			return ErrAlertLimit
		}
		return err
	}

	clients := as.clientStore.Get(userId)
	msg, err := formatMsg(saReq.Type, saReq.Message)
	if err != nil {
		return err
	}

	if trySendToAll(clients, saReq.Roles, saReq.AppId, msg) {
		return nil
	}
	if trySendToAllRolesSpecifiedAppIds(clients, saReq.Roles, saReq.AppId, msg) {
		return nil
	}
	if trySendToSpecifiedRolesAllAppIds(clients, saReq.Roles, saReq.AppId, msg) {
		return nil
	}
	if trySendToSpecifiedRolesSpecifiedAppIds(clients, saReq.Roles, saReq.AppId, msg) {
		return nil
	}
	return nil
}

func (sar *sendAlertReq) validate(val *Validator, r *rules, userId string) error {
	pkg.IsNil(val, "val param is nil")
	pkg.IsNil(r, "r param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	if length := len(strings.TrimSpace(userId)); length < val.MinUserIdLength || length > val.MaxUserIdLength {
		return ErrNotEnoughData
	}
	if len(sar.Roles) < val.MinFilterCount || len(sar.Roles) > val.MaxFilterCount ||
		len(sar.AppId) < val.MinFilterCount || len(sar.AppId) > val.MaxFilterCount {
		return ErrListLength
	}
	if sar.Type != "" && (len(sar.Type) < val.MinTypeLength || r.AllowedTypeLength < len(sar.Type)) {
		return ErrMessageTypeLength
	}
	if len(sar.Message) < val.MinMessageLength || r.AllowedMessageLength < len(sar.Message) {
		return ErrMessageLength
	}
	if sar.Type != "" && !r.Types.ContainsType(userId, sar.Type) {
		return ErrMessageTypeUnknown
	}

	for _, role := range sar.Roles {
		if len(role) < val.MinRoleLength || r.AllowedRoleLength < len(role) {
			return ErrRoleLength
		}
		if !r.Roles.ContainsRole(userId, role) {
			return ErrRoleUnknown
		}
	}

	for _, appId := range sar.AppId {
		if len(appId) < val.MinAppIdLength || r.AllowedAppLength < len(appId) {
			return ErrAppIDLength
		}
		if !r.AppIDs.ContainsAppID(userId, appId) {
			return ErrAppIdUnknown
		}
	}

	return nil
}

// DefaultValidator returns the package's default alert-input and filter limits.
func DefaultValidator() *Validator {
	return &Validator{
		MinUserIdLength:  1,
		MaxUserIdLength:  128,
		MinRoleLength:    1,
		MaxRoleLength:    64,
		MinTypeLength:    1,
		MaxTypeLength:    64,
		MinMessageLength: 1,
		MaxMessageLength: 16 * 1024,
		MinAppIdLength:   1,
		MaxAppIdLength:   128,
		MinFilterCount:   0,
		MaxFilterCount:   100,
	}
}

func (v *Validator) validate() error {
	if v.MinUserIdLength < 1 || v.MaxUserIdLength < v.MinUserIdLength ||
		v.MinRoleLength < 1 || v.MaxRoleLength < v.MinRoleLength ||
		v.MinTypeLength < 1 || v.MaxTypeLength < v.MinTypeLength ||
		v.MinMessageLength < 1 || v.MaxMessageLength < v.MinMessageLength ||
		v.MinAppIdLength < 1 || v.MaxAppIdLength < v.MinAppIdLength ||
		v.MinFilterCount < 0 || v.MaxFilterCount < v.MinFilterCount {
		return ErrNotEnoughData
	}
	return nil
}
