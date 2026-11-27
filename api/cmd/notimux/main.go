// Command notimux runs the HTTP API and wires its providers, persistence,
// middleware, process-local stores, and route handlers.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/bgdimetrius/Notimux/internal/api"
	"github.com/bgdimetrius/Notimux/internal/apps"
	"github.com/bgdimetrius/Notimux/internal/auth"
	"github.com/bgdimetrius/Notimux/internal/billing"
	"github.com/bgdimetrius/Notimux/internal/connections"
	"github.com/bgdimetrius/Notimux/internal/devices"
	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/internal/users"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/config"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bgdimetrius/Notimux/pkg/email"
	applog "github.com/bgdimetrius/Notimux/pkg/logger"
	"github.com/bgdimetrius/Notimux/pkg/paniccatcher"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
)

func createPool(ctx context.Context, cfg config.DatabaseConfig) (*query.Queries, *pgxpool.Pool, error) {
	poolConfig, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse database configuration: %w", err)
	}

	poolConfig.MaxConns = cfg.MaxConnections
	poolConfig.MinConns = cfg.MinConnections
	poolConfig.MinIdleConns = cfg.MinIdleConnections
	poolConfig.MaxConnLifetime = cfg.MaxConnectionLifetime
	poolConfig.MaxConnLifetimeJitter = cfg.LifetimeJitter
	poolConfig.MaxConnIdleTime = cfg.MaxConnectionIdleTime
	poolConfig.HealthCheckPeriod = cfg.HealthCheckPeriod
	poolConfig.PingTimeout = cfg.PingTimeout
	poolConfig.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	poolConfig.ConnConfig.RuntimeParams["application_name"] = cfg.ApplicationName
	poolConfig.ConnConfig.RuntimeParams["statement_timeout"] = cfg.StatementTimeout.String()

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("create database pool: %w", err)
	}

	pingCtx, cancelPing := context.WithTimeout(ctx, cfg.PingTimeout)
	defer cancelPing()
	if err = pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("ping database: %w", err)
	}

	return query.New(pool), pool, nil
}

func picturePaths(cfg config.AssetConfig) map[string]string {
	paths := make(map[string]string, len(cfg.Pictures))
	for _, picture := range cfg.Pictures {
		paths[picture] = path.Join(cfg.PictureDirectory, picture+".png")
	}
	return paths
}

func maxKeyLength[V any](values map[string]V) int {
	maximum := 0
	for value := range values {
		if len(value) > maximum {
			maximum = len(value)
		}
	}
	return maximum
}

func loadRuntimeStores(
	ctx context.Context,
	queries *query.Queries,
	userStore *pkg.UserStore,
	appIDs *pkg.AppIDsStore,
	roles *pkg.RolesStore,
	types *pkg.TypesStore,
	defaultRoles []string,
	defaultTypes []string,
) error {
	userIDs, err := queries.ListUserIDs(ctx)
	if err != nil {
		return fmt.Errorf("load user cache: %w", err)
	}
	for _, userID := range userIDs {
		userStore.Insert(userID)
		roles.Add(userID, defaultRoles)
		types.Add(userID, defaultTypes)

		userAppIDs, err := queries.ListAppIDs(ctx, userID)
		if err != nil {
			return fmt.Errorf("load application cache for user %s: %w", userID, err)
		}
		appIDs.Add(userID, userAppIDs)
	}
	return nil
}

func paddlePlans(configured []config.PlanConfig) []billing.Plan {
	plans := make([]billing.Plan, 0, len(configured))
	for _, plan := range configured {
		plans = append(plans, billing.Plan{
			Code:             plan.Code,
			MonthlyPriceId:   plan.MonthlyPriceID,
			AnnualPriceId:    plan.AnnualPriceID,
			MaxApps:          plan.MaxApps,
			MaxDevices:       plan.MaxDevices,
			MonthlyAlerts:    plan.MonthlyAlerts,
			MaxConnections:   plan.MaxConnections,
			AlertHistoryDays: plan.AlertHistoryDays,
		})
	}
	return plans
}

func originChecker(origins []string) func(*http.Request) bool {
	allowed := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		allowed[strings.TrimSuffix(origin, "/")] = struct{}{}
	}
	return func(request *http.Request) bool {
		_, ok := allowed[strings.TrimSuffix(request.Header.Get("Origin"), "/")]
		return ok
	}
}

func newRateLimitMiddleware(cfg config.ServerConfig) echo.MiddlewareFunc {
	store := middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
		Rate:      cfg.RateLimit,
		Burst:     cfg.RateBurst,
		ExpiresIn: cfg.RateLimiterExpiry,
	})
	return middleware.RateLimiter(store)
}

// newHealthHandler reports whether the service can reach its database within
// the configured ping timeout.
//
// @Summary Check service health
// @Description Returns no content when the database is reachable before the health-check deadline.
// @Tags Health
// @Success 204 "Service is healthy"
// @Failure 503 {object} map[string]string "Database is unavailable"
// @Router /health [get]
func newHealthHandler(pool *pgxpool.Pool, timeout time.Duration) echo.HandlerFunc {
	return func(c *echo.Context) error {
		pingCtx, cancelPing := context.WithTimeout(c.Request().Context(), timeout)
		defer cancelPing()
		if err := pool.Ping(pingCtx); err != nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "service unavailable").Wrap(err)
		}
		return c.NoContent(http.StatusNoContent)
	}
}

// main initializes and runs the Notimux API.
//
// @title Notimux API
// @version 1.0
// @description HTTP and WebSocket API for authentication, alert delivery, applications, devices, users, and billing.
// @BasePath /
// @securityDefinitions.apikey CookieAuth
// @in header
// @name Cookie
// @description Set to access_token=<JWT>.
// @securityDefinitions.apikey RefreshCookieAuth
// @in header
// @name Cookie
// @description Set to access_token=<JWT>; refresh_token=<token>.
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Set to Bearer <API key>.
func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}

	log, err := applog.New(cfg.App.LogLevel)
	if err != nil {
		panic(err)
	}
	defer func() { _ = log.Sync() }()

	queries, pool, err := createPool(context.Background(), cfg.Database)
	if err != nil {
		log.Fatal("database initialization failed", zap.Error(err))
	}
	defer pool.Close()

	pkg.ProviderStore = map[string]struct{}{
		auth.ProviderGoogle: {},
		auth.ProviderGithub: {},
	}
	pkg.OSStore = map[string]struct{}{
		"linux":   {},
		"windows": {},
		"macos":   {},
		"android": {},
		"ios":     {},
	}

	pictures := picturePaths(cfg.Assets)
	userStore := pkg.NewUserStore()
	appIDs := pkg.NewAppIDsStore()
	roles := pkg.NewRolesStore()
	types := pkg.NewTypesStore()
	clients := pkg.NewClientsStore()
	defer clients.Close()

	err = loadRuntimeStores(
		context.Background(), queries,
		userStore, appIDs, roles, types,
		cfg.Alerts.Roles, cfg.Alerts.Types,
	)
	if err != nil {
		log.Fatal("runtime store initialization failed", zap.Error(err))
	}

	resend := email.NewResend(&http.Client{Timeout: cfg.Resend.RequestTimeout}, email.ResendConfig{
		BaseURL: cfg.Resend.BaseURL,
		APIKey:  cfg.Resend.APIKey,
		From:    cfg.Resend.From,
	})

	authConfig := auth.Config{
		JWTSecret:          cfg.Auth.JWTSecret,
		BaseURL:            cfg.Auth.BaseURL,
		FrontendURL:        cfg.Auth.FrontendURL,
		CookieDomain:       cfg.Auth.CookieDomain,
		SecureCookies:      cfg.Auth.SecureCookies,
		GoogleClientID:     cfg.Auth.GoogleClientID,
		GoogleClientSecret: cfg.Auth.GoogleClientSecret,
		GithubClientID:     cfg.Auth.GithubClientID,
		GithubClientSecret: cfg.Auth.GithubClientSecret,
		DefaultPicture:     cfg.Assets.DefaultPicture,
		DefaultPicturePath: pictures[cfg.Assets.DefaultPicture],
	}
	authService := auth.NewAuthService(
		queries, resend, userStore, roles, types,
		cfg.Alerts.Roles, cfg.Alerts.Types, authConfig,
	)
	authHandler := auth.NewAuthHandler(authService, authConfig)

	usersValidator := &users.Validator{
		MaxNameLength:    cfg.Limits.UserName,
		MaxEmailLength:   cfg.Limits.UserEmail,
		MaxPictureLength: maxKeyLength(pictures),
		PicturePaths:     pictures,
	}
	usersService := users.NewUsersService(queries, resend, userStore, usersValidator, users.Config{
		EmailChangeSecret: cfg.Auth.EmailChangeSecret,
	})
	usersHandler := users.NewUsersHandler(usersService, usersValidator)

	entitlementValidator := entitlements.DefaultValidator()
	entitlementService := entitlements.NewService(queries, userStore, entitlementValidator)

	appsValidator := &apps.Validator{
		AvatarPaths:          pictures,
		MaxAppNameLength:     cfg.Limits.AppName,
		MaxDescriptionLength: cfg.Limits.Description,
		MaxAvatarLength:      maxKeyLength(pictures),
	}
	appsService := apps.NewAppsService(queries, userStore, appIDs, appsValidator)
	appsHandler := apps.NewAppsHandler(queries, appsService, entitlementService, appIDs, appsValidator)

	devicesValidator := &devices.Validator{
		MaxDeviceNameLength:  cfg.Limits.DeviceName,
		MaxDescriptionLength: cfg.Limits.Description,
		MaxOSLength:          maxKeyLength(pkg.OSStore),
		MaxPictureLength:     maxKeyLength(pictures),
		PicturePaths:         pictures,
		OSStore:              pkg.OSStore,
	}
	devicesService := devices.NewAuthService(queries, userStore, devicesValidator)
	devicesHandler := devices.NewAuthHandler(queries, devicesService, entitlementService, devicesValidator)

	apiValidator := api.DefaultValidator()
	apiService := api.NewApiService(roles, types, appIDs, userStore, clients, entitlementService, apiValidator)
	apiHandler := api.NewApiHandler(roles, types, appIDs, apiService, apiValidator)
	connectionsHandler := connections.NewHandler(clients, entitlementService, originChecker(cfg.Server.BrowserOrigins))

	billingValidator := billing.DefaultValidator()
	billingConfig := billing.Config{
		APIBaseURL:       cfg.Paddle.APIBaseURL,
		APIKey:           cfg.Paddle.APIKey,
		WebhookSecret:    cfg.Paddle.WebhookSecret,
		SuccessURL:       cfg.Paddle.SuccessURL,
		WebhookTolerance: cfg.Paddle.WebhookTolerance,
		HTTPTimeout:      cfg.Paddle.HTTPTimeout,
	}
	paddle := billing.NewPaddleClient(billingConfig, &http.Client{}, billingValidator)
	planCatalog := billing.NewPlanCatalog(paddlePlans(cfg.Paddle.Plans), billingValidator)
	billingService := billing.NewBillingService(queries, paddle, planCatalog, userStore, billingConfig, billingValidator)
	billingHandler := billing.NewBillingHandler(billingService, planCatalog, billingValidator)
	billingWorker := billing.NewWorker(
		billingService, log,
		cfg.Worker.PaddlePollInterval,
		cfg.Worker.PaddleBatchSize,
		billingValidator,
	)

	sessionStore := pkg.NewSessionStore(
		[]byte(cfg.Session.AuthKey),
		[]byte(cfg.Session.EncryptionKey),
		cfg.Auth.CookieDomain,
		cfg.Auth.SecureCookies,
		cfg.Session.TTL,
	)

	e := echo.New()
	e.IPExtractor = echo.ExtractIPFromXFFHeader(
		echo.TrustLoopback(true),
		echo.TrustPrivateNet(true),
	)
	e.Use(middleware.RequestIDWithConfig(middleware.RequestIDConfig{
		RequestIDHandler: func(c *echo.Context, requestID string) {
			c.Set(pkg.LoggerKey, log.With(zap.String("request_id", requestID)))
		},
	}))
	e.Use(middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogMethod:   true,
		LogURIPath:  true,
		LogStatus:   true,
		LogLatency:  true,
		LogRemoteIP: true,
		HandleError: true,
		LogValuesFunc: func(c *echo.Context, values middleware.RequestLoggerValues) error {
			requestLog, ok := c.Get(pkg.LoggerKey).(*zap.Logger)
			if !ok || requestLog == nil {
				requestLog = log
			}
			fields := []zap.Field{
				zap.String("remote_ip", values.RemoteIP),
				zap.String("method", values.Method),
				zap.String("path", values.URIPath),
				zap.Int("status", values.Status),
				zap.Duration("latency", values.Latency),
			}
			if values.Error != nil {
				fields = append(fields, zap.Error(values.Error))
			}
			switch {
			case values.Status >= http.StatusInternalServerError:
				requestLog.Error("request completed", fields...)
			case values.Status >= http.StatusBadRequest:
				requestLog.Warn("request completed", fields...)
			default:
				requestLog.Info("request completed", fields...)
			}
			return nil
		},
	}))
	e.Use(paniccatcher.Middleware(log))
	e.Use(middleware.ContextTimeoutWithConfig(middleware.ContextTimeoutConfig{
		Timeout: cfg.Server.RequestTimeout,
		ErrorHandler: func(_ *echo.Context, err error) error {
			if err == nil {
				return nil
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return echo.NewHTTPError(http.StatusGatewayTimeout, "request timed out").Wrap(err)
			}
			return err
		},
	}))
	e.Use(middleware.Secure())
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		Skipper: func(c *echo.Context) bool {
			return strings.HasPrefix(c.Request().URL.Path, "/api/")
		},
		AllowOrigins:     cfg.Server.BrowserOrigins,
		AllowHeaders:     []string{echo.HeaderContentType},
		AllowCredentials: true,
	}))
	e.Use(newRateLimitMiddleware(cfg.Server))
	globalBodyLimit, err := middleware.BodyLimitConfig{LimitBytes: cfg.Server.MaxBodyBytes}.ToMiddleware()
	if err != nil {
		log.Fatal("body limit configuration is invalid", zap.Error(err))
	}
	e.Use(globalBodyLimit)
	e.Use(pkg.SessionMiddleware(sessionStore))

	e.GET("/health", newHealthHandler(pool, cfg.Database.PingTimeout))

	rateLimitConfig := middleware.RateLimiterMemoryStoreConfig{
		Rate:      cfg.Server.RateLimit,
		Burst:     cfg.Server.RateBurst,
		ExpiresIn: cfg.Server.RateLimiterExpiry,
	}

	authHandler.RegisterRoutes(e, auth.DefaultRouteMiddleware(rateLimitConfig))

	usersMiddleware := users.DefaultRouteMiddleware(usersValidator, rateLimitConfig)
	usersMiddleware.Authenticate = authHandler.Authenticate
	usersHandler.RegisterRoutes(e, usersMiddleware)

	appsMiddleware := apps.DefaultRouteMiddleware(appsValidator, rateLimitConfig)
	appsMiddleware.Authenticate = authHandler.Authenticate
	appsHandler.RegisterRoutes(e, appsMiddleware)

	devicesMiddleware := devices.DefaultRouteMiddleware(devicesValidator, rateLimitConfig)
	devicesMiddleware.Authenticate = authHandler.Authenticate
	devicesHandler.RegisterRoutes(e, devicesMiddleware)

	connectionsMiddleware := connections.DefaultRouteMiddleware(rateLimitConfig)
	connectionsMiddleware.Authenticate = authHandler.Authenticate
	connectionsHandler.RegisterRoutes(e, connectionsMiddleware)

	billingMiddleware := billing.DefaultRouteMiddleware(billingValidator, rateLimitConfig)
	billingMiddleware.Authenticate = authHandler.Authenticate
	billingHandler.RegisterRoutes(e, cfg.App.Version, billingMiddleware)

	apiMiddleware := api.DefaultRouteMiddleware(apiValidator, rateLimitConfig)
	apiMiddleware.Authenticate = authHandler.AuthenticateAPI
	apiHandler.RegisterRoutes(e, cfg.App.Version, apiMiddleware)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		if err := billingWorker.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("paddle webhook worker stopped", zap.Error(err))
		}
	}()

	server := echo.StartConfig{
		Address:         ":" + cfg.Server.Port,
		GracefulTimeout: cfg.Server.GracefulTimeout,
		BeforeServeFunc: func(server *http.Server) error {
			server.ReadHeaderTimeout = cfg.Server.ReadHeaderTimeout
			server.ReadTimeout = cfg.Server.ReadTimeout
			server.WriteTimeout = cfg.Server.WriteTimeout
			server.IdleTimeout = cfg.Server.IdleTimeout
			return nil
		},
	}
	err = server.Start(ctx, e)
	if err != nil {
		log.Fatal("server stopped", zap.Error(err))
	}
}
