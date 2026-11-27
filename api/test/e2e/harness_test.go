//go:build e2e

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	testOrigin         = "http://notimux.test"
	testPassword       = "correct horse battery staple"
	testWebhookSecret  = "notimux-e2e-paddle-webhook-secret"
	testMonthlyPriceID = "pri_abcdefghijklmnopqrstuvwxyz"
	testAnnualPriceID  = "pri_zyxwvutsrqponmlkjihgfedcba"
)

type testEnvironment struct {
	baseURL  string
	pool     *pgxpool.Pool
	provider *providerProxy
	process  *apiProcess
}

type apiProcess struct {
	command *exec.Cmd
	done    chan struct{}
	output  *synchronizedBuffer

	mu  sync.Mutex
	err error
}

type synchronizedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *synchronizedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

type providerProxy struct {
	listener net.Listener
	ca       *x509.Certificate
	caKey    *rsa.PrivateKey

	certMu sync.Mutex
	certs  map[string]tls.Certificate

	emailMu sync.Mutex
	emails  map[string]capturedEmail

	connectionsMu sync.Mutex
	connections   map[net.Conn]struct{}
	waitGroup     sync.WaitGroup
}

type capturedEmail struct {
	subject string
	code    string
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(data []byte) (int, error) {
	return c.reader.Read(data)
}

func startTestEnvironment(t *testing.T) *testEnvironment {
	t.Helper()
	testcontainers.SkipIfProviderIsNotHealthy(t)

	moduleRoot := apiModuleRoot(t)
	pool, databaseURL := startPostgres(t, moduleRoot)
	provider, proxyURL, certificateFile := startProviderProxy(t)
	port := availablePort(t)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	process := startAPI(t, moduleRoot, databaseURL, proxyURL, certificateFile, baseURL, port)
	waitForAPI(t, process, baseURL+"/health")

	environment := &testEnvironment{
		baseURL:  baseURL,
		pool:     pool,
		provider: provider,
		process:  process,
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Notimux API process output:\n%s", process.output.String())
		}
	})
	return environment
}

func apiModuleRoot(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve E2E test location")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
}

func startPostgres(t *testing.T, moduleRoot string) (*pgxpool.Pool, string) {
	t.Helper()
	ctx := context.Background()
	migration := migrationUpScript(t, moduleRoot)
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("notimux_e2e"),
		postgres.WithUsername("test"),
		postgres.WithPassword("test"),
		postgres.WithInitScripts(migration),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start PostgreSQL with production migration: %v", err)
	}
	t.Cleanup(func() {
		if err := testcontainers.TerminateContainer(container); err != nil {
			t.Errorf("terminate PostgreSQL container: %v", err)
		}
	})

	databaseURL, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("get PostgreSQL connection string: %v", err)
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool, databaseURL
}

func migrationUpScript(t *testing.T, moduleRoot string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(moduleRoot, "infra", "migrations", "000001_initial.sql"))
	if err != nil {
		t.Fatalf("read production migration: %v", err)
	}
	up, _, found := strings.Cut(string(contents), "-- +goose Down")
	if !found {
		t.Fatal("production migration has no Goose down boundary")
	}
	path := filepath.Join(t.TempDir(), "000001_initial.up.sql")
	if err = os.WriteFile(path, []byte(up), 0o600); err != nil {
		t.Fatalf("write PostgreSQL init migration: %v", err)
	}
	return path
}

func startProviderProxy(t *testing.T) (*providerProxy, string, string) {
	t.Helper()
	ca, caKey, caPEM := newCertificateAuthority(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for provider proxy: %v", err)
	}
	proxy := &providerProxy{
		listener:    listener,
		ca:          ca,
		caKey:       caKey,
		certs:       make(map[string]tls.Certificate),
		emails:      make(map[string]capturedEmail),
		connections: make(map[net.Conn]struct{}),
	}
	go proxy.serve()
	t.Cleanup(proxy.close)

	certificateFile := filepath.Join(t.TempDir(), "provider-ca.pem")
	if err := os.WriteFile(certificateFile, caPEM, 0o600); err != nil {
		t.Fatalf("write provider CA certificate: %v", err)
	}
	return proxy, "http://" + listener.Addr().String(), certificateFile
}

func newCertificateAuthority(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate provider CA key: %v", err)
	}
	serial, err := randomSerial()
	if err != nil {
		t.Fatalf("generate provider CA serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Notimux E2E Provider CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create provider CA certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse provider CA certificate: %v", err)
	}
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func (p *providerProxy) serve() {
	for {
		connection, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.connectionsMu.Lock()
		p.connections[connection] = struct{}{}
		p.connectionsMu.Unlock()
		p.waitGroup.Add(1)
		go func() {
			defer p.waitGroup.Done()
			defer func() {
				p.connectionsMu.Lock()
				delete(p.connections, connection)
				p.connectionsMu.Unlock()
				_ = connection.Close()
			}()
			p.handle(connection)
		}()
	}
}

func (p *providerProxy) handle(connection net.Conn) {
	reader := bufio.NewReader(connection)
	connectRequest, err := http.ReadRequest(reader)
	if err != nil || connectRequest.Method != http.MethodConnect {
		return
	}
	if connectRequest.Body != nil {
		_ = connectRequest.Body.Close()
	}
	host := connectRequest.Host
	if splitHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = splitHost
	}
	certificate, err := p.certificate(host)
	if err != nil {
		return
	}
	if _, err = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	tlsConnection := tls.Server(&bufferedConn{Conn: connection, reader: reader}, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	})
	if err = tlsConnection.Handshake(); err != nil {
		return
	}
	tlsReader := bufio.NewReader(tlsConnection)
	for {
		request, readErr := http.ReadRequest(tlsReader)
		if readErr != nil {
			return
		}
		body, readErr := io.ReadAll(request.Body)
		_ = request.Body.Close()
		if readErr != nil {
			return
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		response := p.interceptedResponse(request, body)
		if err = response.Write(tlsConnection); err != nil {
			_ = response.Body.Close()
			return
		}
		_ = response.Body.Close()
		if request.Close {
			return
		}
	}
}

func (p *providerProxy) certificate(host string) (tls.Certificate, error) {
	p.certMu.Lock()
	defer p.certMu.Unlock()
	if certificate, ok := p.certs[host]; ok {
		return certificate, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	p.certs[host] = certificate
	return certificate, nil
}

func (p *providerProxy) interceptedResponse(request *http.Request, body []byte) *http.Response {
	if request.Host == "api.resend.com" && request.Method == http.MethodPost && request.URL.Path == "/emails" {
		var payload struct {
			To      []string `json:"to"`
			Subject string   `json:"subject"`
			HTML    string   `json:"html"`
		}
		if json.Unmarshal(body, &payload) == nil && len(payload.To) == 1 {
			code := confirmationCode(payload.HTML)
			if code != "" {
				p.emailMu.Lock()
				p.emails[payload.To[0]] = capturedEmail{subject: payload.Subject, code: code}
				p.emailMu.Unlock()
				return providerJSONResponse(request, http.StatusOK, `{"id":"email_e2e_delivery"}`)
			}
		}
		return providerJSONResponse(request, http.StatusBadRequest, `{"message":"invalid email payload"}`)
	}
	return providerJSONResponse(request, http.StatusBadGateway, `{"message":"unexpected provider request"}`)
}

func confirmationCode(html string) string {
	const marker = "<strong>"
	start := strings.Index(html, marker)
	if start < 0 {
		return ""
	}
	start += len(marker)
	end := strings.Index(html[start:], "</strong>")
	if end < 0 {
		return ""
	}
	code := html[start : start+end]
	for _, character := range code {
		if character < '0' || character > '9' {
			return ""
		}
	}
	return code
}

func (p *providerProxy) emailFor(t *testing.T, destination, subject string) string {
	t.Helper()
	p.emailMu.Lock()
	defer p.emailMu.Unlock()
	email, ok := p.emails[destination]
	if !ok {
		t.Fatalf("no intercepted email for %s", destination)
	}
	if email.subject != subject {
		t.Fatalf("email subject = %q; want %q", email.subject, subject)
	}
	return email.code
}

func providerJSONResponse(request *http.Request, status int, body string) *http.Response {
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        headers,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}
}

func (p *providerProxy) close() {
	_ = p.listener.Close()
	p.connectionsMu.Lock()
	for connection := range p.connections {
		_ = connection.Close()
	}
	p.connectionsMu.Unlock()
	p.waitGroup.Wait()
}

func availablePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve API port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err = listener.Close(); err != nil {
		t.Fatalf("release API port: %v", err)
	}
	return port
}

func startAPI(t *testing.T, moduleRoot, databaseURL, proxyURL, certificateFile, baseURL string, port int) *apiProcess {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "notimux-api")
	build := exec.Command("go", "build", "-o", binary, "./cmd/notimux")
	build.Dir = moduleRoot
	buildOutput, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("build Notimux API: %v\n%s", err, buildOutput)
	}

	command := exec.Command(binary)
	command.Dir = moduleRoot
	command.Env = replaceEnvironment(os.Environ(), map[string]string{
		"APP_ENV":                       "test",
		"APP_VERSION":                   "v1",
		"LOG_LEVEL":                     "error",
		"PORT":                          strconv.Itoa(port),
		"BROWSER_ORIGINS":               testOrigin,
		"HTTP_REQUEST_TIMEOUT":          "5s",
		"HTTP_WRITE_TIMEOUT":            "6s",
		"HTTP_RATE_LIMIT":               "100000",
		"HTTP_RATE_BURST":               "100000",
		"DATABASE_URL":                  databaseURL,
		"DATABASE_MIN_IDLE_CONNECTIONS": "0",
		"JWT_SECRET":                    "01234567890123456789012345678901",
		"EMAIL_CHANGE_SECRET":           "abcdef0123456789abcdef0123456789",
		"API_BASE_URL":                  baseURL,
		"FRONTEND_URL":                  testOrigin + "/signed-in",
		"AUTH_COOKIE_DOMAIN":            "",
		"AUTH_SECURE_COOKIES":           "false",
		"GOOGLE_CLIENT_ID":              "notimux-e2e-google-client",
		"GOOGLE_CLIENT_SECRET":          "notimux-e2e-google-secret",
		"GITHUB_CLIENT_ID":              "notimux-e2e-github-client",
		"GITHUB_CLIENT_SECRET":          "notimux-e2e-github-secret",
		"SESSION_AUTH_KEY":              "01234567890123456789012345678901",
		"SESSION_ENCRYPTION_KEY":        "01234567890123456789012345678901",
		"RESEND_BASE_URL":               "https://api.resend.com",
		"RESEND_API_KEY":                "re_notimux_e2e",
		"RESEND_FROM":                   "Notimux <no-reply@notimux.test>",
		"RESEND_REQUEST_TIMEOUT":        "2s",
		"PADDLE_API_BASE_URL":           "https://api.paddle.com",
		"PADDLE_API_KEY":                "pdl_notimux_e2e",
		"PADDLE_WEBHOOK_SECRET":         testWebhookSecret,
		"PADDLE_SUCCESS_URL":            testOrigin + "/billing/success",
		"PADDLE_HTTP_TIMEOUT":           "2s",
		"PADDLE_PLANS_JSON":             `[{"code":"starter","monthly_price_id":"` + testMonthlyPriceID + `","annual_price_id":"` + testAnnualPriceID + `","max_apps":2,"max_devices":2,"monthly_alerts":2,"max_connections":1,"alert_history_days":30}]`,
		"PADDLE_WORKER_POLL_INTERVAL":   "1h",
		"ALERT_ROLES":                   "all,admin",
		"ALERT_TYPES":                   "warning,info",
		"PICTURES":                      "picutre1,picutre2,picutre3",
		"DEFAULT_PICTURE":               "picutre1",
		"HTTPS_PROXY":                   proxyURL,
		"HTTP_PROXY":                    proxyURL,
		"ALL_PROXY":                     "",
		"NO_PROXY":                      "127.0.0.1,localhost",
		"SSL_CERT_FILE":                 certificateFile,
	})
	output := new(synchronizedBuffer)
	command.Stdout = output
	command.Stderr = output
	if err = command.Start(); err != nil {
		t.Fatalf("start Notimux API: %v", err)
	}

	process := &apiProcess{command: command, done: make(chan struct{}), output: output}
	go func() {
		waitErr := command.Wait()
		process.mu.Lock()
		process.err = waitErr
		process.mu.Unlock()
		close(process.done)
	}()
	t.Cleanup(func() { stopAPI(t, process) })
	return process
}

func replaceEnvironment(current []string, replacements map[string]string) []string {
	result := make([]string, 0, len(current)+len(replacements))
	for _, entry := range current {
		name, _, _ := strings.Cut(entry, "=")
		if _, replaced := replacements[name]; !replaced {
			result = append(result, entry)
		}
	}
	for name, value := range replacements {
		result = append(result, name+"="+value)
	}
	return result
}

func stopAPI(t *testing.T, process *apiProcess) {
	t.Helper()
	select {
	case <-process.done:
		return
	default:
	}
	if err := process.command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("signal Notimux API process: %v", err)
		return
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-process.done:
	case <-timer.C:
		if err := process.command.Process.Kill(); err != nil {
			t.Errorf("kill Notimux API after shutdown timeout: %v", err)
		}
		<-process.done
	}
}

func waitForAPI(t *testing.T, process *apiProcess, readinessURL string) {
	t.Helper()
	client := newAPIClient(t)
	deadline := time.NewTimer(20 * time.Second)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer deadline.Stop()
	defer ticker.Stop()

	for {
		request, err := http.NewRequest(http.MethodGet, readinessURL, nil)
		if err != nil {
			t.Fatalf("create readiness request: %v", err)
		}
		response, requestErr := client.Do(request)
		if requestErr == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusNoContent {
				return
			}
		}

		select {
		case <-process.done:
			process.mu.Lock()
			processErr := process.err
			process.mu.Unlock()
			t.Fatalf("Notimux API exited before becoming ready: %v\n%s", processErr, process.output.String())
		case <-deadline.C:
			t.Fatalf("Notimux API did not become ready\n%s", process.output.String())
		case <-ticker.C:
		}
	}
}

func newAPIClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &http.Client{
		Jar:       jar,
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
}

func newNoRedirectClient(t *testing.T) *http.Client {
	t.Helper()
	client := newAPIClient(t)
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client
}

func doRequest(t *testing.T, client *http.Client, method, target, contentType, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create %s %s request: %v", method, target, err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send %s %s request: %v", method, target, err)
	}
	return response
}

func requireStatus(t *testing.T, response *http.Response, want int) {
	t.Helper()
	if response.StatusCode == want {
		return
	}
	body, _ := io.ReadAll(response.Body)
	t.Fatalf("status = %d, body = %q; want %d", response.StatusCode, body, want)
}

func requireEmptyBody(t *testing.T, body io.Reader) {
	t.Helper()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("response body = %q; want empty body", data)
	}
}

func decodeJSON(t *testing.T, reader io.Reader, target any) {
	t.Helper()
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(target); err != nil {
		t.Fatalf("decode JSON response: %v", err)
	}
}

func requireJSONResponse(t *testing.T, response *http.Response) {
	t.Helper()
	contentType := response.Header.Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/json") && !strings.HasPrefix(contentType, "application/problem+json") {
		t.Fatalf("Content-Type = %q; want a JSON media type", contentType)
	}
	var body map[string]any
	decodeJSON(t, response.Body, &body)
	if len(body) == 0 {
		t.Fatal("JSON response is empty")
	}
}

func signUpUser(t *testing.T, environment *testEnvironment, name, email string) *http.Client {
	t.Helper()
	client := newAPIClient(t)
	body := fmt.Sprintf(`{"name":%q,"email":%q,"password":%q}`, name, email, testPassword)
	response := doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/email/sign-up", "application/json", body)
	requireStatus(t, response, http.StatusAccepted)
	var status struct {
		Status string `json:"status"`
	}
	decodeJSON(t, response.Body, &status)
	_ = response.Body.Close()
	if status.Status != "confirmation_required" {
		t.Fatalf("signup status = %q; want confirmation_required", status.Status)
	}

	code := environment.provider.emailFor(t, strings.ToLower(email), "Confirm your Notimux account")
	codeNumber, err := strconv.Atoi(code)
	if err != nil {
		t.Fatalf("parse signup confirmation code %q: %v", code, err)
	}
	confirmationBody := fmt.Sprintf(`{"email":%q,"code":%d}`, strings.ToLower(email), codeNumber)
	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/email/sign-up/confirm", "application/json", confirmationBody)
	defer response.Body.Close()
	requireStatus(t, response, http.StatusCreated)
	requireEmptyBody(t, response.Body)
	requireAuthCookies(t, client, environment.baseURL)
	return client
}

func requireAuthCookies(t *testing.T, client *http.Client, baseURL string) map[string]*http.Cookie {
	t.Helper()
	parsed, err := url.Parse(baseURL + "/")
	if err != nil {
		t.Fatalf("parse API base URL: %v", err)
	}
	result := make(map[string]*http.Cookie)
	for _, cookie := range client.Jar.Cookies(parsed) {
		result[cookie.Name] = cookie
	}
	refreshURL, err := url.Parse(baseURL + "/auth/refresh")
	if err != nil {
		t.Fatalf("parse refresh URL: %v", err)
	}
	for _, cookie := range client.Jar.Cookies(refreshURL) {
		result[cookie.Name] = cookie
	}
	for _, name := range []string{"access_token", "refresh_token"} {
		if result[name] == nil {
			t.Fatalf("cookie jar does not contain %s", name)
		}
	}
	return result
}

func currentUserID(t *testing.T, environment *testEnvironment, client *http.Client) string {
	t.Helper()
	response := doRequest(t, client, http.MethodGet, environment.baseURL+"/user/", "", "")
	defer response.Body.Close()
	requireStatus(t, response, http.StatusOK)
	var profile struct {
		ID string `json:"id"`
	}
	decodeJSON(t, response.Body, &profile)
	if profile.ID == "" {
		t.Fatal("profile response has an empty user ID")
	}
	return profile.ID
}

func seedSubscription(t *testing.T, environment *testEnvironment, userID string, maxApps, maxDevices int, monthlyAlerts int64, maxConnections int) {
	t.Helper()
	identifier := strings.ReplaceAll(uuid.NewString(), "-", "")[:26]
	ctx := context.Background()
	_, err := environment.pool.Exec(ctx, `
		INSERT INTO billing_customers (user_id, paddle_customer_id)
		VALUES (CAST($1 AS text)::uuid, $2)
	`, userID, "ctm_"+identifier)
	if err != nil {
		t.Fatalf("seed billing customer: %v", err)
	}
	_, err = environment.pool.Exec(ctx, `
		INSERT INTO billing_subscriptions (
			user_id, paddle_subscription_id, paddle_customer_id, paddle_price_id,
			paddle_product_id, plan_code, billing_interval, status,
			current_period_start, current_period_end, price, currency,
			max_apps, max_devices, monthly_alerts, max_connections,
			alert_history_days, paddle_event_id, paddle_event_occurred_at
		) VALUES (
			CAST($1 AS text)::uuid, $2, $3, $4, $5, 'starter', 'month', 'active',
			clock_timestamp() - interval '1 hour', clock_timestamp() + interval '1 hour',
			1000, 'USD', $6, $7, $8, $9, 30, $10, clock_timestamp() - interval '1 minute'
		)
	`, userID, "sub_"+identifier, "ctm_"+identifier, testMonthlyPriceID,
		"pro_"+identifier, maxApps, maxDevices, monthlyAlerts, maxConnections, "evt_"+identifier)
	if err != nil {
		t.Fatalf("seed subscription entitlement: %v", err)
	}
}

func paddleSignature(body []byte, timestamp int64) string {
	seconds := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(testWebhookSecret))
	_, _ = mac.Write([]byte(seconds + ":" + string(body)))
	return "ts=" + seconds + ";h1=" + hex.EncodeToString(mac.Sum(nil))
}
