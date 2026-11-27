package pkg

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// GetLogger returns the request-scoped logger installed by middleware.
// c must be non-nil and must contain a non-nil *zap.Logger under LoggerKey;
// otherwise GetLogger panics.
func GetLogger(c *echo.Context) *zap.Logger {
	switch log := c.Get(LoggerKey).(type) {
	case *zap.Logger:
		return log
	default:
		panic("no logger provided or unknow type of logger")
	}
}

// IsError panics with msg when err is non-nil. msg is not validated and may be
// empty. IsError is intended for trusted startup and constructor invariants,
// not runtime failures.
func IsError(err error, msg string) {
	if err != nil {
		panic(fmt.Sprintf("%v %s", err, msg))
	}
}

// IsNil panics with msg when v is nil, including a typed nil channel, function,
// interface, map, pointer, or slice. msg is not validated and may be empty.
func IsNil(v any, msg string) {
	if v == nil {
		panic(msg)
	}

	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			panic(msg)
		}
	}
}

// IsEmpty panics with msg when s is exactly empty; whitespace-only strings are
// accepted. msg is not validated and may be empty.
func IsEmpty(s string, msg string) {
	if s == "" {
		panic(msg)
	}
}

// IsUserIdValidInM requires a non-nil userStore containing userId and panics
// with msg otherwise. userId and msg are compared or used verbatim.
func IsUserIdValidInM(userStore *UserStore, userId, msg string) {
	if !userStore.Contains(userId) {
		panic(msg)
	}
}

// IsAppIdValidInM requires a non-nil appIdsStore in which appId belongs to
// userId and panics with msg otherwise. Both identifiers are compared verbatim.
func IsAppIdValidInM(appIdsStore *AppIDsStore, userId, appId, msg string) {
	savedAppIds := appIdsStore.Get(userId)
	if !slices.Contains(savedAppIds, appId) {
		panic(msg)
	}
}

// IsFalse panics with msg when cond is false. msg is not validated and may be empty.
func IsFalse(cond bool, msg string) {
	if !cond {
		panic(msg)
	}
}
