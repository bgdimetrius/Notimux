// Package config loads and validates the API's runtime configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ilyakaznacheev/cleanenv"
	"go.uber.org/zap/zapcore"
)

// Config groups settings for every dependency assembled by main.
type Config struct {
	App      AppConfig
	Server   ServerConfig
	Database DatabaseConfig
	Auth     AuthConfig
	Session  SessionConfig
	Resend   ResendConfig
	Paddle   PaddleConfig
	Alerts   AlertConfig
	Assets   AssetConfig
	Limits   LimitConfig
	Worker   WorkerConfig
}

type AppConfig struct {
	Version     string `env:"APP_VERSION" env-default:"v1"`
	Environment string `env:"APP_ENV" env-default:"development"`
	LogLevel    string `env:"LOG_LEVEL" env-default:"info"`
}

type ServerConfig struct {
	Port              string        `env:"PORT" env-default:"4162"`
	BrowserOrigins    []string      `env:"BROWSER_ORIGINS" env-separator:"," env-default:"https://notimux.com"`
	ReadHeaderTimeout time.Duration `env:"HTTP_READ_HEADER_TIMEOUT" env-default:"10s"`
	ReadTimeout       time.Duration `env:"HTTP_READ_TIMEOUT" env-default:"30s"`
	RequestTimeout    time.Duration `env:"HTTP_REQUEST_TIMEOUT" env-default:"2m"`
	WriteTimeout      time.Duration `env:"HTTP_WRITE_TIMEOUT" env-default:"2m5s"`
	IdleTimeout       time.Duration `env:"HTTP_IDLE_TIMEOUT" env-default:"2m"`
	GracefulTimeout   time.Duration `env:"HTTP_GRACEFUL_TIMEOUT" env-default:"10s"`
	MaxBodyBytes      int64         `env:"HTTP_MAX_BODY_BYTES" env-default:"1048576"`
	RateLimit         float64       `env:"HTTP_RATE_LIMIT" env-default:"10"`
	RateBurst         int           `env:"HTTP_RATE_BURST" env-default:"20"`
	RateLimiterExpiry time.Duration `env:"HTTP_RATE_LIMITER_EXPIRY" env-default:"3m"`
}

type DatabaseConfig struct {
	URL                   string        `env:"DATABASE_URL"`
	URLFile               string        `env:"DATABASE_URL_FILE"`
	ApplicationName       string        `env:"DATABASE_APPLICATION_NAME" env-default:"notimux_api"`
	MaxConnections        int32         `env:"DATABASE_MAX_CONNECTIONS" env-default:"10"`
	MinConnections        int32         `env:"DATABASE_MIN_CONNECTIONS" env-default:"0"`
	MinIdleConnections    int32         `env:"DATABASE_MIN_IDLE_CONNECTIONS" env-default:"1"`
	MaxConnectionLifetime time.Duration `env:"DATABASE_MAX_CONNECTION_LIFETIME" env-default:"1h"`
	LifetimeJitter        time.Duration `env:"DATABASE_LIFETIME_JITTER" env-default:"5m"`
	MaxConnectionIdleTime time.Duration `env:"DATABASE_MAX_CONNECTION_IDLE_TIME" env-default:"15m"`
	HealthCheckPeriod     time.Duration `env:"DATABASE_HEALTH_CHECK_PERIOD" env-default:"1m"`
	PingTimeout           time.Duration `env:"DATABASE_PING_TIMEOUT" env-default:"5s"`
	ConnectTimeout        time.Duration `env:"DATABASE_CONNECT_TIMEOUT" env-default:"5s"`
	StatementTimeout      time.Duration `env:"DATABASE_STATEMENT_TIMEOUT" env-default:"5s"`
}

type AuthConfig struct {
	JWTSecret              string `env:"JWT_SECRET"`
	JWTSecretFile          string `env:"JWT_SECRET_FILE"`
	EmailChangeSecret      string `env:"EMAIL_CHANGE_SECRET"`
	EmailChangeSecretFile  string `env:"EMAIL_CHANGE_SECRET_FILE"`
	BaseURL                string `env:"API_BASE_URL" env-default:"http://localhost:4162"`
	FrontendURL            string `env:"FRONTEND_URL" env-default:"http://localhost:5173"`
	CookieDomain           string `env:"AUTH_COOKIE_DOMAIN"`
	SecureCookies          bool   `env:"AUTH_SECURE_COOKIES" env-default:"false"`
	GoogleClientID         string `env:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret     string `env:"GOOGLE_CLIENT_SECRET"`
	GoogleClientSecretFile string `env:"GOOGLE_CLIENT_SECRET_FILE"`
	GithubClientID         string `env:"GITHUB_CLIENT_ID"`
	GithubClientSecret     string `env:"GITHUB_CLIENT_SECRET"`
	GithubClientSecretFile string `env:"GITHUB_CLIENT_SECRET_FILE"`
}

type SessionConfig struct {
	AuthKey           string        `env:"SESSION_AUTH_KEY"`
	AuthKeyFile       string        `env:"SESSION_AUTH_KEY_FILE"`
	EncryptionKey     string        `env:"SESSION_ENCRYPTION_KEY"`
	EncryptionKeyFile string        `env:"SESSION_ENCRYPTION_KEY_FILE"`
	TTL               time.Duration `env:"SESSION_TTL" env-default:"10m"`
}

type ResendConfig struct {
	BaseURL        string        `env:"RESEND_BASE_URL" env-default:"https://api.resend.com"`
	APIKey         string        `env:"RESEND_API_KEY"`
	APIKeyFile     string        `env:"RESEND_API_KEY_FILE"`
	From           string        `env:"RESEND_FROM"`
	RequestTimeout time.Duration `env:"RESEND_REQUEST_TIMEOUT" env-default:"10s"`
}

type PaddleConfig struct {
	APIBaseURL        string        `env:"PADDLE_API_BASE_URL" env-default:"https://api.paddle.com"`
	APIKey            string        `env:"PADDLE_API_KEY"`
	APIKeyFile        string        `env:"PADDLE_API_KEY_FILE"`
	WebhookSecret     string        `env:"PADDLE_WEBHOOK_SECRET"`
	WebhookSecretFile string        `env:"PADDLE_WEBHOOK_SECRET_FILE"`
	SuccessURL        string        `env:"PADDLE_SUCCESS_URL"`
	WebhookTolerance  time.Duration `env:"PADDLE_WEBHOOK_TOLERANCE" env-default:"5m"`
	HTTPTimeout       time.Duration `env:"PADDLE_HTTP_TIMEOUT" env-default:"10s"`
	PlansJSON         string        `env:"PADDLE_PLANS_JSON"`
	PlansJSONFile     string        `env:"PADDLE_PLANS_JSON_FILE"`
	Plans             []PlanConfig
}

type PlanConfig struct {
	Code             string `json:"code"`
	MonthlyPriceID   string `json:"monthly_price_id"`
	AnnualPriceID    string `json:"annual_price_id"`
	MaxApps          int    `json:"max_apps"`
	MaxDevices       int    `json:"max_devices"`
	MonthlyAlerts    int64  `json:"monthly_alerts"`
	MaxConnections   int    `json:"max_connections"`
	AlertHistoryDays int    `json:"alert_history_days"`
}

type AlertConfig struct {
	Roles []string `env:"ALERT_ROLES" env-separator:"," env-default:"all"`
	Types []string `env:"ALERT_TYPES" env-separator:"," env-default:"warning"`
}

type AssetConfig struct {
	PictureDirectory string   `env:"PICTURE_DIRECTORY" env-default:"assets/pictures"`
	Pictures         []string `env:"PICTURES" env-separator:"," env-default:"picutre1,picutre2,picutre3"`
	DefaultPicture   string   `env:"DEFAULT_PICTURE" env-default:"picutre1"`
}

type LimitConfig struct {
	AppName     int `env:"MAX_APP_NAME_BYTES" env-default:"200"`
	DeviceName  int `env:"MAX_DEVICE_NAME_BYTES" env-default:"200"`
	Description int `env:"MAX_DESCRIPTION_BYTES" env-default:"4000"`
	UserName    int `env:"MAX_USER_NAME_BYTES" env-default:"400"`
	UserEmail   int `env:"MAX_USER_EMAIL_BYTES" env-default:"320"`
}

type WorkerConfig struct {
	PaddlePollInterval time.Duration `env:"PADDLE_WORKER_POLL_INTERVAL" env-default:"2s"`
	PaddleBatchSize    int           `env:"PADDLE_WORKER_BATCH_SIZE" env-default:"25"`
}

// Load reads environment variables, resolves file-backed secrets and JSON, and
// returns only validated configuration.
func Load() (*Config, error) {
	cfg := &Config{}
	if err := cleanenv.ReadEnv(cfg); err != nil {
		return nil, fmt.Errorf("read environment: %w", err)
	}

	values := []struct {
		name  string
		value *string
		file  string
	}{
		{"DATABASE_URL", &cfg.Database.URL, cfg.Database.URLFile},
		{"JWT_SECRET", &cfg.Auth.JWTSecret, cfg.Auth.JWTSecretFile},
		{"EMAIL_CHANGE_SECRET", &cfg.Auth.EmailChangeSecret, cfg.Auth.EmailChangeSecretFile},
		{"GOOGLE_CLIENT_SECRET", &cfg.Auth.GoogleClientSecret, cfg.Auth.GoogleClientSecretFile},
		{"GITHUB_CLIENT_SECRET", &cfg.Auth.GithubClientSecret, cfg.Auth.GithubClientSecretFile},
		{"SESSION_AUTH_KEY", &cfg.Session.AuthKey, cfg.Session.AuthKeyFile},
		{"SESSION_ENCRYPTION_KEY", &cfg.Session.EncryptionKey, cfg.Session.EncryptionKeyFile},
		{"RESEND_API_KEY", &cfg.Resend.APIKey, cfg.Resend.APIKeyFile},
		{"PADDLE_API_KEY", &cfg.Paddle.APIKey, cfg.Paddle.APIKeyFile},
		{"PADDLE_WEBHOOK_SECRET", &cfg.Paddle.WebhookSecret, cfg.Paddle.WebhookSecretFile},
		{"PADDLE_PLANS_JSON", &cfg.Paddle.PlansJSON, cfg.Paddle.PlansJSONFile},
	}
	for _, candidate := range values {
		resolved, err := resolveValue(candidate.name, *candidate.value, candidate.file)
		if err != nil {
			return nil, err
		}
		*candidate.value = resolved
	}

	cfg.App.Version = strings.Trim(strings.TrimSpace(cfg.App.Version), "/")
	cfg.Server.BrowserOrigins = cleanList(cfg.Server.BrowserOrigins)
	cfg.Alerts.Roles = cleanList(cfg.Alerts.Roles)
	cfg.Alerts.Types = cleanList(cfg.Alerts.Types)
	cfg.Assets.Pictures = cleanList(cfg.Assets.Pictures)
	cfg.Assets.PictureDirectory = strings.Trim(strings.TrimSpace(cfg.Assets.PictureDirectory), "/")
	if err := json.Unmarshal([]byte(cfg.Paddle.PlansJSON), &cfg.Paddle.Plans); err != nil {
		return nil, fmt.Errorf("decode PADDLE_PLANS_JSON: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate configuration: %w", err)
	}
	return cfg, nil
}

func (cfg *Config) Validate() error {
	if cfg == nil {
		return errors.New("configuration is nil")
	}

	var level zapcore.Level
	if err := level.UnmarshalText([]byte(strings.ToLower(strings.TrimSpace(cfg.App.LogLevel)))); err != nil {
		return fmt.Errorf("LOG_LEVEL: %w", err)
	}
	if len(cfg.App.Version) < 1 || len(cfg.App.Version) > 16 {
		return errors.New("APP_VERSION must contain 1 through 16 characters")
	}
	switch cfg.App.Environment {
	case "development", "test", "staging", "production":
	default:
		return fmt.Errorf("APP_ENV must be development, test, staging, or production, got %q", cfg.App.Environment)
	}

	port, err := strconv.Atoi(cfg.Server.Port)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("PORT must be a number from 1 to 65535, got %q", cfg.Server.Port)
	}
	if err := validateServer(cfg.Server); err != nil {
		return err
	}
	if err := validateDatabase(cfg.Database); err != nil {
		return err
	}
	if err := validateAuth(cfg.Auth, cfg.App.Environment); err != nil {
		return err
	}
	if len(cfg.Session.AuthKey) < 32 {
		return errors.New("SESSION_AUTH_KEY must contain at least 32 bytes")
	}
	if length := len(cfg.Session.EncryptionKey); length != 16 && length != 24 && length != 32 {
		return errors.New("SESSION_ENCRYPTION_KEY must contain 16, 24, or 32 bytes")
	}
	if cfg.Session.TTL <= 0 {
		return errors.New("SESSION_TTL must be positive")
	}
	if err := validateProviderConfig(cfg); err != nil {
		return err
	}
	if err := validateUniqueList("ALERT_ROLES", cfg.Alerts.Roles); err != nil {
		return err
	}
	if err := validateUniqueList("ALERT_TYPES", cfg.Alerts.Types); err != nil {
		return err
	}
	if err := validateAssets(cfg.Assets); err != nil {
		return err
	}
	if cfg.Limits.AppName <= 0 || cfg.Limits.DeviceName <= 0 || cfg.Limits.Description <= 0 ||
		cfg.Limits.UserName <= 0 || cfg.Limits.UserEmail <= 0 {
		return errors.New("all configured field limits must be positive")
	}
	if cfg.Worker.PaddlePollInterval < 100*time.Millisecond || cfg.Worker.PaddlePollInterval > time.Hour {
		return errors.New("PADDLE_WORKER_POLL_INTERVAL must be from 100ms through 1h")
	}
	if cfg.Worker.PaddleBatchSize < 1 || cfg.Worker.PaddleBatchSize > 100 {
		return errors.New("PADDLE_WORKER_BATCH_SIZE must be from 1 through 100")
	}
	return nil
}

func validateServer(cfg ServerConfig) error {
	if len(cfg.BrowserOrigins) == 0 {
		return errors.New("BROWSER_ORIGINS must contain at least one origin")
	}
	for _, origin := range cfg.BrowserOrigins {
		if err := validateOrigin(origin); err != nil {
			return fmt.Errorf("BROWSER_ORIGINS: %w", err)
		}
	}
	if cfg.ReadHeaderTimeout <= 0 || cfg.ReadTimeout <= 0 || cfg.RequestTimeout <= 0 ||
		cfg.WriteTimeout <= 0 || cfg.IdleTimeout <= 0 || cfg.GracefulTimeout <= 0 {
		return errors.New("all HTTP timeouts must be positive")
	}
	if cfg.RequestTimeout >= cfg.WriteTimeout {
		return errors.New("HTTP_REQUEST_TIMEOUT must be shorter than HTTP_WRITE_TIMEOUT")
	}
	if cfg.MaxBodyBytes <= 0 || cfg.RateLimit <= 0 || cfg.RateBurst <= 0 || cfg.RateLimiterExpiry <= 0 {
		return errors.New("HTTP body and rate-limit settings must be positive")
	}
	return nil
}

func validateDatabase(cfg DatabaseConfig) error {
	if strings.TrimSpace(cfg.URL) == "" {
		return errors.New("DATABASE_URL or DATABASE_URL_FILE is required")
	}
	if strings.TrimSpace(cfg.ApplicationName) == "" {
		return errors.New("DATABASE_APPLICATION_NAME must not be empty")
	}
	if cfg.MaxConnections <= 0 || cfg.MinConnections < 0 || cfg.MinIdleConnections < 0 ||
		cfg.MinConnections > cfg.MaxConnections || cfg.MinIdleConnections > cfg.MaxConnections {
		return errors.New("database connection counts are invalid")
	}
	if cfg.MaxConnectionLifetime <= 0 || cfg.LifetimeJitter < 0 || cfg.MaxConnectionIdleTime <= 0 ||
		cfg.HealthCheckPeriod <= 0 || cfg.PingTimeout <= 0 || cfg.ConnectTimeout <= 0 || cfg.StatementTimeout <= 0 {
		return errors.New("database durations must be positive (lifetime jitter may be zero)")
	}
	return nil
}

func validateAuth(cfg AuthConfig, environment string) error {
	if len(cfg.JWTSecret) < 32 || len(cfg.EmailChangeSecret) < 32 {
		return errors.New("JWT_SECRET and EMAIL_CHANGE_SECRET must each contain at least 32 bytes")
	}
	if err := validateHTTPURL(cfg.BaseURL); err != nil {
		return fmt.Errorf("API_BASE_URL: %w", err)
	}
	if err := validateHTTPURL(cfg.FrontendURL); err != nil {
		return fmt.Errorf("FRONTEND_URL: %w", err)
	}
	if strings.TrimSpace(cfg.GoogleClientID) == "" || strings.TrimSpace(cfg.GoogleClientSecret) == "" ||
		strings.TrimSpace(cfg.GithubClientID) == "" || strings.TrimSpace(cfg.GithubClientSecret) == "" {
		return errors.New("google and GitHub OAuth credentials are required")
	}
	if environment == "production" && !cfg.SecureCookies {
		return errors.New("AUTH_SECURE_COOKIES must be true in production")
	}
	return nil
}

func validateProviderConfig(cfg *Config) error {
	if err := validateHTTPURL(cfg.Resend.BaseURL); err != nil {
		return fmt.Errorf("RESEND_BASE_URL: %w", err)
	}
	if strings.TrimSpace(cfg.Resend.APIKey) == "" || strings.TrimSpace(cfg.Resend.From) == "" {
		return errors.New("RESEND_API_KEY and RESEND_FROM are required")
	}
	if cfg.Resend.RequestTimeout <= 0 || cfg.Resend.RequestTimeout >= cfg.Server.RequestTimeout {
		return errors.New("RESEND_REQUEST_TIMEOUT must be positive and shorter than HTTP_REQUEST_TIMEOUT")
	}
	if err := validateHTTPURL(cfg.Paddle.APIBaseURL); err != nil {
		return fmt.Errorf("PADDLE_API_BASE_URL: %w", err)
	}
	if err := validateHTTPURL(cfg.Paddle.SuccessURL); err != nil {
		return fmt.Errorf("PADDLE_SUCCESS_URL: %w", err)
	}
	if strings.TrimSpace(cfg.Paddle.APIKey) == "" || strings.TrimSpace(cfg.Paddle.WebhookSecret) == "" {
		return errors.New("PADDLE_API_KEY and PADDLE_WEBHOOK_SECRET are required")
	}
	if cfg.Paddle.WebhookTolerance < time.Second || cfg.Paddle.WebhookTolerance > 10*time.Minute {
		return errors.New("PADDLE_WEBHOOK_TOLERANCE must be from 1s through 10m")
	}
	if cfg.Paddle.HTTPTimeout < time.Second || cfg.Paddle.HTTPTimeout > time.Minute {
		return errors.New("PADDLE_HTTP_TIMEOUT must be from 1s through 1m")
	}
	if len(cfg.Paddle.Plans) == 0 {
		return errors.New("PADDLE_PLANS_JSON must contain at least one plan")
	}
	if len(cfg.Paddle.Plans) > 32 {
		return errors.New("PADDLE_PLANS_JSON must contain no more than 32 plans")
	}
	planCodes := make(map[string]struct{}, len(cfg.Paddle.Plans))
	priceIDs := make(map[string]struct{}, len(cfg.Paddle.Plans)*2)
	for _, plan := range cfg.Paddle.Plans {
		code := strings.ToLower(plan.Code)
		if strings.TrimSpace(plan.Code) != plan.Code || len(code) < 2 || len(code) > 32 {
			return fmt.Errorf("PADDLE_PLANS_JSON contains invalid plan code %q", plan.Code)
		}
		if _, exists := planCodes[code]; exists {
			return fmt.Errorf("PADDLE_PLANS_JSON contains duplicate plan code %q", plan.Code)
		}
		planCodes[code] = struct{}{}
		for _, priceID := range []string{plan.MonthlyPriceID, plan.AnnualPriceID} {
			if !strings.HasPrefix(priceID, "pri_") || len(priceID) < 5 || len(priceID) > 64 {
				return fmt.Errorf("PADDLE_PLANS_JSON contains invalid price ID %q", priceID)
			}
			if _, exists := priceIDs[priceID]; exists {
				return fmt.Errorf("PADDLE_PLANS_JSON contains duplicate price ID %q", priceID)
			}
			priceIDs[priceID] = struct{}{}
		}
		if plan.MaxApps < 0 || plan.MaxApps > 1_000_000 ||
			plan.MaxDevices < 0 || plan.MaxDevices > 1_000_000 ||
			plan.MaxConnections < 0 || plan.MaxConnections > 1_000_000 ||
			plan.AlertHistoryDays < 0 || plan.AlertHistoryDays > 1_000_000 ||
			plan.MonthlyAlerts < 0 || plan.MonthlyAlerts > 1_000_000_000 {
			return fmt.Errorf("PADDLE_PLANS_JSON plan %q contains an invalid resource limit", plan.Code)
		}
	}
	return nil
}

func validateAssets(cfg AssetConfig) error {
	if cfg.PictureDirectory == "" || path.IsAbs(cfg.PictureDirectory) || path.Clean(cfg.PictureDirectory) != cfg.PictureDirectory || strings.HasPrefix(cfg.PictureDirectory, "../") {
		return errors.New("PICTURE_DIRECTORY must be a clean relative path")
	}
	if err := validateUniqueList("PICTURES", cfg.Pictures); err != nil {
		return err
	}
	known := false
	databasePictures := map[string]struct{}{
		"picutre1": {},
		"picutre2": {},
		"picutre3": {},
	}
	for _, picture := range cfg.Pictures {
		if strings.ContainsAny(picture, "/\\") || picture == "." || picture == ".." {
			return fmt.Errorf("PICTURES contains invalid name %q", picture)
		}
		if _, exists := databasePictures[picture]; !exists {
			return fmt.Errorf("PICTURES contains %q, which is not present in the database picture enums", picture)
		}
		known = known || picture == cfg.DefaultPicture
	}
	if !known {
		return errors.New("DEFAULT_PICTURE must exist in PICTURES")
	}
	return nil
}

func validateOrigin(origin string) error {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid origin %q", origin)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return fmt.Errorf("origin must not contain credentials, path, query, or fragment: %q", origin)
	}
	return nil
}

func validateHTTPURL(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid HTTP URL %q", value)
	}
	return nil
}

func resolveValue(name, value, file string) (string, error) {
	value = strings.TrimSpace(value)
	file = strings.TrimSpace(file)
	if value != "" && file != "" {
		return "", fmt.Errorf("set only one of %s and %s_FILE", name, name)
	}
	if file == "" {
		return value, nil
	}
	contents, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("read %s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(contents)), nil
}

func cleanList(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func validateUniqueList(name string, values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("%s must contain at least one value", name)
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			return fmt.Errorf("%s contains duplicate value %q", name, value)
		}
		seen[value] = struct{}{}
	}
	return nil
}
