// SPDX-License-Identifier: MIT
// Package baccarat provides a zero-dependency Go SDK for the Baccarat Live Platform
// B2B Operator Seamless Wallet API (v1.7.0).
package baccarat

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	SandboxBaseURL       = "https://api.lt.cniia.cloud"
	MaxDetailWindowMs    = int64(604_800_000) // 7 days in ms
	MaxPageSize          = 20_000
	MaxWebhookBodyBytes  = 1_048_576          // 1 MiB
	maxHTTPResponseBytes = 16 * 1024 * 1024   // 16 MiB

	EnvSandbox    = "SANDBOX"
	EnvProduction = "PRODUCTION"

	SC_OK                           = "SC_OK"
	SC_INVALID_REQUEST              = "SC_INVALID_REQUEST"
	SC_AUTHENTICATION_FAILED        = "SC_AUTHENTICATION_FAILED"
	SC_INVALID_SIGNATURE            = "SC_INVALID_SIGNATURE"
	SC_INVALID_TOKEN                = "SC_INVALID_TOKEN"
	SC_INVALID_GAME                 = "SC_INVALID_GAME"
	SC_USER_NOT_EXISTS              = "SC_USER_NOT_EXISTS"
	SC_USER_DISABLED                = "SC_USER_DISABLED"
	SC_WRONG_CURRENCY               = "SC_WRONG_CURRENCY"
	SC_CURRENCY_NOT_SUPPORTED       = "SC_CURRENCY_NOT_SUPPORTED"
	SC_INSUFFICIENT_FUNDS           = "SC_INSUFFICIENT_FUNDS"
	SC_TRANSACTION_DUPLICATED       = "SC_TRANSACTION_DUPLICATED"
	SC_TRANSACTION_NOT_EXISTS       = "SC_TRANSACTION_NOT_EXISTS"
	SC_TRANSACTION_STILL_PROCESSING = "SC_TRANSACTION_STILL_PROCESSING"
	SC_OPERATOR_TIMEOUT             = "SC_OPERATOR_TIMEOUT"
	SC_UNDER_MAINTENANCE            = "SC_UNDER_MAINTENANCE"
	SC_GAME_DISABLED                = "SC_GAME_DISABLED"
	SC_RATE_LIMITED                 = "SC_RATE_LIMITED"
)

var (
	hex64Re     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	decimalRe   = regexp.MustCompile(`^(-?)(\d+)(?:\.(\d+))?$`)
	traceHintRe = regexp.MustCompile(`"traceId"\s*:\s*"([A-Za-z0-9_.:-]{1,128})"`)
)

func IsRetryableStatus(status string) bool {
	s := strings.TrimSpace(status)
	return s == SC_TRANSACTION_STILL_PROCESSING || s == SC_OPERATOR_TIMEOUT || s == SC_RATE_LIMITED
}

var validErrorStatusCodes = map[string]struct{}{
	SC_INVALID_REQUEST:              {},
	SC_AUTHENTICATION_FAILED:        {},
	SC_INVALID_SIGNATURE:            {},
	SC_INVALID_TOKEN:                {},
	SC_INVALID_GAME:                 {},
	SC_USER_NOT_EXISTS:              {},
	SC_USER_DISABLED:                {},
	SC_WRONG_CURRENCY:               {},
	SC_CURRENCY_NOT_SUPPORTED:       {},
	SC_INSUFFICIENT_FUNDS:           {},
	SC_TRANSACTION_DUPLICATED:       {},
	SC_TRANSACTION_NOT_EXISTS:       {},
	SC_TRANSACTION_STILL_PROCESSING: {},
	SC_OPERATOR_TIMEOUT:             {},
	SC_UNDER_MAINTENANCE:            {},
	SC_GAME_DISABLED:                {},
	SC_RATE_LIMITED:                 {},
}

func isValidErrorStatusCode(status string) bool {
	_, ok := validErrorStatusCodes[status]
	return ok
}

type SdkError struct {
	Code    string
	Message string
}

func (e *SdkError) Error() string {
	return e.Message
}

type ApiError struct {
	TraceID    string
	Status     string
	Message    string
	Validation map[string]string
	HTTPStatus int
}

func (e *ApiError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("B2B API error: %s", e.Status)
}

func (e *ApiError) IsRetryable() bool {
	return IsRetryableStatus(e.Status)
}

// ── 1. Raw-Byte HMAC-SHA256 Signing & Timing-Safe Verification ──────────────

func SignBody(rawBody []byte, hmacSecret string) (string, error) {
	if hmacSecret == "" {
		return "", &SdkError{Code: "INVALID_CONFIG", Message: "hmacSecret must be non-empty"}
	}
	// CRITICAL: Use raw UTF-8 string bytes of hmacSecret directly — NEVER Base64-decode!
	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func VerifySignature(rawBody []byte, signatureHeader string, hmacSecret string) bool {
	if hmacSecret == "" {
		return false
	}
	trimmed := strings.TrimSpace(signatureHeader)
	if !hex64Re.MatchString(trimmed) {
		return false
	}
	actualBytes, err := hex.DecodeString(strings.ToLower(trimmed))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write(rawBody)
	expectedBytes := mac.Sum(nil)
	return hmac.Equal(actualBytes, expectedBytes)
}

func VerifyWebhookHeaders(apiKeyHeader, signatureHeader string, rawBody []byte, expectedApiKey, hmacSecret string) string {
	expKey := strings.TrimSpace(expectedApiKey)
	actKey := strings.TrimSpace(apiKeyHeader)
	if expKey == "" || actKey == "" || subtle.ConstantTimeCompare([]byte(actKey), []byte(expKey)) != 1 {
		return SC_AUTHENTICATION_FAILED
	}
	if !VerifySignature(rawBody, signatureHeader, hmacSecret) {
		return SC_INVALID_SIGNATURE
	}
	return SC_OK
}

// ── 2. Arbitrary-Precision Decimal <-> Ledger Units (math/big.Int) ──────────

func DecimalToLedgerUnits(raw string, displayExponent int, allowNegative bool) (*big.Int, error) {
	if displayExponent < 0 || displayExponent > 18 {
		return nil, &SdkError{Code: "INVALID_DISPLAY_EXPONENT", Message: "displayExponent out of range 0..18"}
	}
	text := strings.TrimSpace(raw)
	m := decimalRe.FindStringSubmatch(text)
	if m == nil {
		return nil, &SdkError{Code: "INVALID_DECIMAL_AMOUNT", Message: "malformed decimal amount: " + raw}
	}
	negative := m[1] == "-"
	wholePart := m[2]
	rawFrac := m[3]
	scaleDigits := displayExponent + 3
	trimmedFrac := strings.TrimRight(rawFrac, "0")
	if len(trimmedFrac) > scaleDigits {
		return nil, &SdkError{Code: "DECIMAL_PRECISION_EXCEEDED", Message: "decimal precision exceeded"}
	}
	fracPadded := trimmedFrac + strings.Repeat("0", scaleDigits-len(trimmedFrac))
	divisor := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(scaleDigits)), nil)

	wholeInt, ok := new(big.Int).SetString(wholePart, 10)
	if !ok {
		return nil, &SdkError{Code: "INVALID_DECIMAL_AMOUNT", Message: "invalid whole part"}
	}
	fracInt := big.NewInt(0)
	if fracPadded != "" {
		fracInt, _ = new(big.Int).SetString(fracPadded, 10)
	}
	abs := new(big.Int).Mul(wholeInt, divisor)
	abs.Add(abs, fracInt)
	if negative && abs.Sign() > 0 {
		if !allowNegative {
			return nil, &SdkError{Code: "NEGATIVE_DECIMAL_FORBIDDEN", Message: "negative decimal amount forbidden"}
		}
		return abs.Neg(abs), nil
	}
	return abs, nil
}

func LedgerUnitsToDecimal(amount *big.Int, displayExponent int) (string, error) {
	if displayExponent < 0 || displayExponent > 18 {
		return "", &SdkError{Code: "INVALID_DISPLAY_EXPONENT", Message: "displayExponent out of range 0..18"}
	}
	if amount == nil {
		amount = big.NewInt(0)
	}
	negative := amount.Sign() < 0
	abs := new(big.Int).Abs(amount)
	scaleDigits := displayExponent + 3
	divisor := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(scaleDigits)), nil)
	whole, frac := new(big.Int).QuoRem(abs, divisor, new(big.Int))
	sign := ""
	if negative {
		sign = "-"
	}
	if displayExponent == 0 {
		if frac.Sign() == 0 {
			return sign + whole.String(), nil
		}
		fracStr := frac.String()
		if len(fracStr) < 3 {
			fracStr = strings.Repeat("0", 3-len(fracStr)) + fracStr
		}
		sub := strings.TrimRight(fracStr, "0")
		return sign + whole.String() + "." + sub, nil
	}
	fracStr := frac.String()
	if len(fracStr) < scaleDigits {
		fracStr = strings.Repeat("0", scaleDigits-len(fracStr)) + fracStr
	}
	shown := fracStr[:displayExponent]
	sub := strings.TrimRight(fracStr[displayExponent:], "0")
	return sign + whole.String() + "." + shown + sub, nil
}

// ── 3. Canonical Idempotency Fingerprints ───────────────────────────────────

func EncodeTupleFingerprint(domain string, fields []string) string {
	var b strings.Builder
	b.WriteString("v1|")
	b.WriteString(domain)
	for _, f := range fields {
		b.WriteByte('|')
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

type WalletBalanceRequest struct {
	TraceID  string `json:"traceId"`
	Username string `json:"username"`
	Currency string `json:"currency"`
	Token    string `json:"token"`
}

type WalletBetRequest struct {
	TraceID               string  `json:"traceId"`
	Username              string  `json:"username"`
	TransactionID         string  `json:"transactionId"`
	BetID                 string  `json:"betId"`
	ExternalTransactionID string  `json:"externalTransactionId"`
	Amount                string  `json:"amount"`
	Currency              string  `json:"currency"`
	Token                 string  `json:"token"`
	GameCode              string  `json:"gameCode"`
	TableID               string  `json:"tableId,omitempty"`
	RoundID               string  `json:"roundId"`
	ShoeID                *string `json:"shoeId,omitempty"`
	RoundNo               *int    `json:"roundNo,omitempty"`
	BetSide               *string `json:"betSide,omitempty"`
	Timestamp             int64   `json:"timestamp"`
}

type WalletBetResultRequest struct {
	TraceID               string  `json:"traceId"`
	Username              string  `json:"username"`
	TransactionID         string  `json:"transactionId"`
	BetID                 string  `json:"betId"`
	ExternalTransactionID string  `json:"externalTransactionId"`
	RoundID               string  `json:"roundId"`
	BetAmount             string  `json:"betAmount"`
	WinAmount             string  `json:"winAmount"`
	EffectiveTurnover     string  `json:"effectiveTurnover"`
	WinLoss               string  `json:"winLoss"`
	JackpotAmount         string  `json:"jackpotAmount"`
	ResultType            string  `json:"resultType"`
	IsFreespin            int     `json:"isFreespin"`
	IsEndRound            int     `json:"isEndRound"`
	Currency              string  `json:"currency"`
	Token                 string  `json:"token"`
	GameCode              string  `json:"gameCode"`
	TableID               string  `json:"tableId,omitempty"`
	BetSide               *string `json:"betSide,omitempty"`
	RoundOutcome          *string `json:"roundOutcome,omitempty"`
	BetTime               int64   `json:"betTime"`
	SettledTime           int64   `json:"settledTime"`
}

type WalletRollbackRequest struct {
	TraceID               string `json:"traceId"`
	Username              string `json:"username"`
	TransactionID         string `json:"transactionId"`
	BetID                 string `json:"betId"`
	ExternalTransactionID string `json:"externalTransactionId"`
	RoundID               string `json:"roundId"`
	Amount                string `json:"amount"`
	Currency              string `json:"currency"`
	Token                 string `json:"token"`
	GameCode              string `json:"gameCode"`
	Timestamp             int64  `json:"timestamp"`
}

type WalletAdjustmentRequest struct {
	TraceID               string `json:"traceId"`
	Username              string `json:"username"`
	TransactionID         string `json:"transactionId"`
	BetID                 string `json:"betId"`
	ExternalTransactionID string `json:"externalTransactionId"`
	RoundID               string `json:"roundId"`
	Direction             string `json:"direction"`
	Amount                string `json:"amount"`
	Currency              string `json:"currency"`
	ReasonCode            string `json:"reasonCode"`
	ReferenceNo           string `json:"referenceNo,omitempty"`
	Memo                  string `json:"memo,omitempty"`
	Token                 string `json:"token,omitempty"`
	GameCode              string `json:"gameCode"`
	Timestamp             int64  `json:"timestamp"`
}

func BetFingerprint(p WalletBetRequest) string {
	return EncodeTupleFingerprint("wallet/bet", []string{
		p.TransactionID, p.Username, p.BetID, p.ExternalTransactionID,
		p.RoundID, p.Currency, p.GameCode, p.Amount,
	})
}

func BetResultFingerprint(p WalletBetResultRequest) string {
	return EncodeTupleFingerprint("wallet/bet_result", []string{
		p.TransactionID, p.Username, p.BetID, p.ExternalTransactionID,
		p.RoundID, p.Currency, p.GameCode, p.BetAmount, p.WinAmount,
		p.EffectiveTurnover, p.WinLoss, p.JackpotAmount, p.ResultType,
		strconv.Itoa(p.IsFreespin), strconv.Itoa(p.IsEndRound), strconv.FormatInt(p.BetTime, 10),
	})
}

func RollbackFingerprint(p WalletRollbackRequest) string {
	return EncodeTupleFingerprint("wallet/rollback", []string{
		p.TransactionID, p.Username, p.BetID, p.ExternalTransactionID,
		p.RoundID, p.Currency, p.GameCode, p.Amount,
	})
}

func AdjustmentFingerprint(p WalletAdjustmentRequest) string {
	return EncodeTupleFingerprint("wallet/adjustment", []string{
		p.TransactionID, p.Username, p.BetID, p.ExternalTransactionID,
		p.RoundID, p.Currency, p.GameCode, p.Direction, p.Amount, p.ReasonCode,
	})
}

// ── 4. Config & S2S Client (/operator/v1/*) ─────────────────────────────────

type Config struct {
	APIKey        string
	HMACSecret    string
	Environment   string
	BaseURL       string
	Timeout       time.Duration
	HTTPClient    *http.Client
	SendTimestamp bool
}

type Client struct {
	apiKey        string
	hmacSecret    string
	baseURL       string
	httpClient    *http.Client
	sendTimestamp bool
}

func NewClient(cfg Config) (*Client, error) {
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		return nil, &SdkError{Code: "INVALID_CONFIG", Message: "APIKey is required"}
	}
	if cfg.HMACSecret == "" {
		return nil, &SdkError{Code: "INVALID_CONFIG", Message: "HMACSecret is required"}
	}
	env := cfg.Environment
	if env == "" {
		env = EnvProduction
	}
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		if env == EnvSandbox {
			base = SandboxBaseURL
		} else {
			return nil, &SdkError{Code: "INVALID_CONFIG", Message: "BaseURL is required when Environment is PRODUCTION"}
		}
	}
	lower := strings.ToLower(base)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return nil, &SdkError{Code: "INVALID_CONFIG", Message: "BaseURL must start with http:// or https://"}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	var hc *http.Client
	if cfg.HTTPClient == nil {
		hc = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *cfg.HTTPClient
		if cp.Timeout <= 0 {
			cp.Timeout = timeout
		}
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		hc = &cp
	}
	return &Client{
		apiKey:        key,
		hmacSecret:    cfg.HMACSecret,
		baseURL:       strings.TrimRight(base, "/"),
		httpClient:    hc,
		sendTimestamp: cfg.SendTimestamp,
	}, nil
}

func newUUIDv4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

func isJSONObjectBytes(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
}

func fallbackStatusForHttp(httpStatus int) string {
	if httpStatus == http.StatusTooManyRequests {
		return SC_RATE_LIMITED
	}
	if httpStatus >= 500 || httpStatus == http.StatusRequestTimeout {
		return SC_OPERATOR_TIMEOUT
	}
	return SC_INVALID_REQUEST
}

type rawEnvelope struct {
	TraceID    string            `json:"traceId"`
	Status     string            `json:"status"`
	Message    string            `json:"message"`
	Validation map[string]string `json:"validation"`
	Data       json.RawMessage   `json:"data"`
}

func (c *Client) postSigned(ctx context.Context, route string, reqBody any, traceID string, outData any) (string, error) {
	rawBytes, err := marshalNoEscapeHTML(reqBody)
	if err != nil {
		return "", err
	}
	sig, err := SignBody(rawBytes, c.hmacSecret)
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+route, bytes.NewReader(rawBytes))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("X-API-Key", c.apiKey)
	httpReq.Header.Set("X-Signature", sig)
	if c.sendTimestamp {
		httpReq.Header.Set("X-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return "", &SdkError{Code: SC_OPERATOR_TIMEOUT, Message: "network error: " + err.Error()}
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return "", &SdkError{Code: SC_OPERATOR_TIMEOUT, Message: "read error: " + err.Error()}
	}
	if len(respBytes) > maxHTTPResponseBytes {
		return traceID, &ApiError{
			TraceID:    traceID,
			Status:     SC_INVALID_REQUEST,
			Message:    "gateway response exceeded 16 MiB limit",
			HTTPStatus: resp.StatusCode,
		}
	}
	var env rawEnvelope
	if !isJSONObjectBytes(respBytes) || json.Unmarshal(respBytes, &env) != nil {
		st := fallbackStatusForHttp(resp.StatusCode)
		return "", &ApiError{TraceID: traceID, Status: st, Message: fmt.Sprintf("non-JSON HTTP %d", resp.StatusCode), HTTPStatus: resp.StatusCode}
	}
	effTrace := env.TraceID
	if effTrace == "" {
		effTrace = traceID
	}
	rawStatus := strings.TrimSpace(env.Status)
	if resp.StatusCode != http.StatusOK || rawStatus != SC_OK {
		st := rawStatus
		if st == "" {
			st = fallbackStatusForHttp(resp.StatusCode)
		}
		return effTrace, &ApiError{
			TraceID:    effTrace,
			Status:     st,
			Message:    env.Message,
			Validation: env.Validation,
			HTTPStatus: resp.StatusCode,
		}
	}
	if outData != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, outData); err != nil {
			return effTrace, err
		}
	}
	return effTrace, nil
}

type PingRequest struct {
	TraceID string `json:"traceId"`
}

type PingData struct {
	OperatorID         string  `json:"operatorId"`
	OperatorName       string  `json:"operatorName,omitempty"`
	CallerIP           *string `json:"callerIp,omitempty"`
	CallbackConfigured bool    `json:"callbackConfigured,omitempty"`
	ServerTime         int64   `json:"serverTime"`
}

func (c *Client) Ping(ctx context.Context, req PingRequest) (*PingData, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data PingData
	traceID, err := c.postSigned(ctx, "/operator/v1/ping", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type CreateGameUrlRequest struct {
	TraceID   string `json:"traceId"`
	Username  string `json:"username"`
	TableID   string `json:"tableId,omitempty"`
	EntryMode string `json:"entryMode,omitempty"`
	Language  string `json:"language,omitempty"`
	Platform  string `json:"platform"`
	Currency  string `json:"currency"`
	LobbyURL  string `json:"lobbyUrl"`
	IPAddress string `json:"ipAddress"`
}

type CreateGameUrlData struct {
	GameURL   string `json:"gameUrl"`
	Token     string `json:"token"`
	EntryMode string `json:"entryMode,omitempty"`
}

func (c *Client) CreateGameUrl(ctx context.Context, req CreateGameUrlRequest) (*CreateGameUrlData, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data CreateGameUrlData
	traceID, err := c.postSigned(ctx, "/operator/v1/game/url", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type ListTablesRequest struct {
	TraceID  string `json:"traceId"`
	Currency string `json:"currency,omitempty"`
	PageNo   int    `json:"pageNo,omitempty"`
	PageSize int    `json:"pageSize,omitempty"`
}

type TableCatalogItem struct {
	TableID       string   `json:"tableId"`
	GameCode      string   `json:"gameCode"`
	TableName     string   `json:"tableName"`
	GameType      string   `json:"gameType"`
	Currency      string   `json:"currency"`
	Status        string   `json:"status"`
	MinBet        *string  `json:"minBet"`
	MaxBet        *string  `json:"maxBet"`
	ChipUnit      *string  `json:"chipUnit"`
	Languages     []string `json:"languages"`
	Platforms     []string `json:"platforms"`
	CoverImageURL *string  `json:"coverImageUrl"`
}

type ListTablesData struct {
	Tables   []TableCatalogItem `json:"tables"`
	PageNo   int                `json:"pageNo"`
	PageSize int                `json:"pageSize"`
	Total    int                `json:"total"`
}

func (c *Client) ListTables(ctx context.Context, req ListTablesRequest) (*ListTablesData, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data ListTablesData
	traceID, err := c.postSigned(ctx, "/operator/v1/game/tables", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type TerminateSessionsRequest struct {
	TraceID  string `json:"traceId"`
	Username string `json:"username,omitempty"`
	Scope    string `json:"scope,omitempty"`
}

type TerminateSessionsData struct {
	Scope               string `json:"scope,omitempty"`
	Username            string `json:"username,omitempty"`
	TerminatedSessions  int    `json:"terminatedSessions"`
	RevokedLaunchTokens int    `json:"revokedLaunchTokens"`
}

func (c *Client) TerminateSessions(ctx context.Context, req TerminateSessionsRequest) (*TerminateSessionsData, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data TerminateSessionsData
	traceID, err := c.postSigned(ctx, "/operator/v1/game/terminate", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type GameCcuRequest struct {
	TraceID string `json:"traceId"`
	TableID string `json:"tableId,omitempty"`
}

type GameCcuTableItem struct {
	TableID     string `json:"tableId"`
	GameCode    string `json:"gameCode"`
	PlayerCount int    `json:"playerCount"`
}

type GameCcuData struct {
	OperatorID    string             `json:"operatorId"`
	OnlinePlayers int                `json:"onlinePlayers"`
	SeatedPlayers int                `json:"seatedPlayers"`
	LobbyPlayers  int                `json:"lobbyPlayers"`
	Tables        []GameCcuTableItem `json:"tables"`
	ServerTime    int64              `json:"serverTime"`
}

func (c *Client) GetGameCcu(ctx context.Context, req GameCcuRequest) (*GameCcuData, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data GameCcuData
	traceID, err := c.postSigned(ctx, "/operator/v1/game/ccu", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type UpdatePlayerStatusRequest struct {
	TraceID        string  `json:"traceId"`
	Username       string  `json:"username"`
	Action         string  `json:"action,omitempty"`
	Status         string  `json:"status,omitempty"`
	BettingEnabled *bool   `json:"bettingEnabled,omitempty"`
	ResetPnlWindow *bool   `json:"resetPnlWindow,omitempty"`
	Reason         *string `json:"reason,omitempty"`
	// ClearReason, when true with nil Reason, explicitly emits "reason": null
	// so Action="SET" clears a previously saved reason without breaking omitempty semantics.
	ClearReason bool `json:"-"`
}

func (r UpdatePlayerStatusRequest) MarshalJSON() ([]byte, error) {
	if r.ClearReason && r.Reason == nil {
		type clearStatusPayload struct {
			TraceID        string  `json:"traceId"`
			Username       string  `json:"username"`
			Action         string  `json:"action,omitempty"`
			Status         string  `json:"status,omitempty"`
			BettingEnabled *bool   `json:"bettingEnabled,omitempty"`
			ResetPnlWindow *bool   `json:"resetPnlWindow,omitempty"`
			Reason         *string `json:"reason"`
		}
		return marshalNoEscapeHTML(clearStatusPayload{
			TraceID:        r.TraceID,
			Username:       r.Username,
			Action:         r.Action,
			Status:         r.Status,
			BettingEnabled: r.BettingEnabled,
			ResetPnlWindow: r.ResetPnlWindow,
			Reason:         nil,
		})
	}
	type alias UpdatePlayerStatusRequest
	return marshalNoEscapeHTML(alias(r))
}

func (c *Client) UpdatePlayerStatus(ctx context.Context, req UpdatePlayerStatusRequest) (map[string]any, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data map[string]any
	traceID, err := c.postSigned(ctx, "/operator/v1/player/status", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return data, traceID, nil
}

type UpdatePlayerLimitsRequest struct {
	TraceID       string   `json:"traceId"`
	Username      string   `json:"username"`
	Currency      string   `json:"currency"`
	Action        string   `json:"action,omitempty"`
	MinBet        *string  `json:"minBet,omitempty"`
	MaxBet        *string  `json:"maxBet,omitempty"`
	MaxTableRound *string  `json:"maxTableRound,omitempty"`
	MaxUserDay    *string  `json:"maxUserDay,omitempty"`
	MaxLossPerDay *string  `json:"maxLossPerDay,omitempty"`
	CustomChips   []string `json:"customChips,omitempty"`
	// Clear* flags, when true with a nil/empty corresponding field, explicitly emit JSON null
	// (or "customChips": [] for ClearCustomChips) so Action="SET" clears individual fields.
	ClearMinBet        bool `json:"-"`
	ClearMaxBet        bool `json:"-"`
	ClearMaxTableRound bool `json:"-"`
	ClearMaxUserDay    bool `json:"-"`
	ClearMaxLossPerDay bool `json:"-"`
	ClearCustomChips   bool `json:"-"`
}

func (r UpdatePlayerLimitsRequest) MarshalJSON() ([]byte, error) {
	clearCustom := r.ClearCustomChips && len(r.CustomChips) == 0
	clearMin := r.ClearMinBet && r.MinBet == nil
	clearMax := r.ClearMaxBet && r.MaxBet == nil
	clearTableRound := r.ClearMaxTableRound && r.MaxTableRound == nil
	clearUserDay := r.ClearMaxUserDay && r.MaxUserDay == nil
	clearLossDay := r.ClearMaxLossPerDay && r.MaxLossPerDay == nil
	if !clearCustom && !clearMin && !clearMax && !clearTableRound && !clearUserDay && !clearLossDay {
		type alias UpdatePlayerLimitsRequest
		return marshalNoEscapeHTML(alias(r))
	}
	m := map[string]any{
		"traceId":  r.TraceID,
		"username": r.Username,
		"currency": r.Currency,
	}
	if r.Action != "" {
		m["action"] = r.Action
	}
	if r.MinBet != nil {
		m["minBet"] = *r.MinBet
	} else if clearMin {
		m["minBet"] = nil
	}
	if r.MaxBet != nil {
		m["maxBet"] = *r.MaxBet
	} else if clearMax {
		m["maxBet"] = nil
	}
	if r.MaxTableRound != nil {
		m["maxTableRound"] = *r.MaxTableRound
	} else if clearTableRound {
		m["maxTableRound"] = nil
	}
	if r.MaxUserDay != nil {
		m["maxUserDay"] = *r.MaxUserDay
	} else if clearUserDay {
		m["maxUserDay"] = nil
	}
	if r.MaxLossPerDay != nil {
		m["maxLossPerDay"] = *r.MaxLossPerDay
	} else if clearLossDay {
		m["maxLossPerDay"] = nil
	}
	if len(r.CustomChips) > 0 {
		m["customChips"] = r.CustomChips
	} else if clearCustom {
		m["customChips"] = []string{}
	}
	return marshalNoEscapeHTML(m)
}

func (c *Client) UpdatePlayerLimits(ctx context.Context, req UpdatePlayerLimitsRequest) (map[string]any, string, error) {
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data map[string]any
	traceID, err := c.postSigned(ctx, "/operator/v1/player/limits", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return data, traceID, nil
}

type PlayerBalanceNotifyRequest struct {
	TraceID  string `json:"traceId"`
	Username string `json:"username"`
	Currency string `json:"currency,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type PlayerBalanceNotifyData struct {
	Username       string  `json:"username"`
	Currency       *string `json:"currency"`
	Notified       bool    `json:"notified"`
	ActiveSessions int     `json:"activeSessions"`
	ServerTime     int64   `json:"serverTime"`
}

func (c *Client) NotifyPlayerBalance(ctx context.Context, req PlayerBalanceNotifyRequest) (*PlayerBalanceNotifyData, string, error) {
	if strings.TrimSpace(req.Username) == "" {
		return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "username is required"}
	}
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data PlayerBalanceNotifyData
	traceID, err := c.postSigned(ctx, "/operator/v1/player/balance-notify", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type ListTransactionsRequest struct {
	TraceID  string `json:"traceId"`
	FromTime int64  `json:"fromTime"`
	ToTime   int64  `json:"toTime"`
	TimeType string `json:"timeType,omitempty"`
	Status   *int   `json:"status,omitempty"`
	Username string `json:"username,omitempty"`
	TableID  string `json:"tableId,omitempty"`
	RoundID  string `json:"roundId,omitempty"`
	PageNo   int    `json:"pageNo,omitempty"`
	PageSize int    `json:"pageSize,omitempty"`
}

type ReconcileTransactionRow struct {
	BetID                 string  `json:"betId"`
	RoundID               string  `json:"roundId"`
	ExternalTransactionID string  `json:"externalTransactionId"`
	Username              string  `json:"username"`
	CurrencyCode          string  `json:"currencyCode"`
	GameCode              string  `json:"gameCode"`
	BetSide               string  `json:"betSide"`
	BetAmount             string  `json:"betAmount"`
	WinAmount             string  `json:"winAmount"`
	WinLoss               string  `json:"winLoss"`
	EffectiveTurnover     string  `json:"effectiveTurnover"`
	Status                int     `json:"status"`
	VendorBetTime         int64   `json:"vendorBetTime"`
	VendorSettleTime      *int64  `json:"vendorSettleTime"`
	BetTransactionID      *string `json:"betTransactionId"`
	SettleTransactionID   *string `json:"settleTransactionId"`
	PayoutVersion         *string `json:"payoutVersion"`
	IsAdjusted            bool    `json:"isAdjusted"`
	RoundOutcome          *string `json:"roundOutcome"`
}

type ListTransactionsData struct {
	Transactions []ReconcileTransactionRow `json:"transactions"`
	PageNo       int                       `json:"pageNo"`
	PageSize     int                       `json:"pageSize"`
	Total        int                       `json:"total"`
}

func (c *Client) ListTransactions(ctx context.Context, req ListTransactionsRequest) (*ListTransactionsData, string, error) {
	if req.FromTime < 0 || req.ToTime < req.FromTime {
		return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "invalid [FromTime, ToTime] window"}
	}
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data ListTransactionsData
	traceID, err := c.postSigned(ctx, "/operator/v1/transaction/list", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

func (c *Client) ListAllTransactions(ctx context.Context, fromTime, toTime int64, pageSize int) ([]ReconcileTransactionRow, error) {
	return c.ListAllTransactionsWithOptions(ctx, ListTransactionsRequest{
		FromTime: fromTime,
		ToTime:   toTime,
		PageSize: pageSize,
	}, 3, time.Second)
}

func (c *Client) ListAllTransactionsWithOptions(
	ctx context.Context,
	baseReq ListTransactionsRequest,
	rateLimitMaxRetries int,
	rateLimitBackoff time.Duration,
) ([]ReconcileTransactionRow, error) {
	pageSize := baseReq.PageSize
	if pageSize == 0 {
		pageSize = 2000
	}
	if pageSize < 1 || pageSize > MaxPageSize {
		return nil, &SdkError{Code: "INVALID_ARGUMENT", Message: fmt.Sprintf("pageSize must be in 1..%d", MaxPageSize)}
	}
	if rateLimitMaxRetries < 0 {
		rateLimitMaxRetries = 0
	}
	var all []ReconcileTransactionRow
	pageNo := 1
	for {
		req := baseReq
		req.TraceID = ""
		req.PageNo = pageNo
		req.PageSize = pageSize
		var data *ListTransactionsData
		var err error
		for attempt := 0; ; attempt++ {
			data, _, err = c.ListTransactions(ctx, req)
			if err == nil {
				break
			}
			var apiErr *ApiError
			if errors.As(err, &apiErr) && apiErr.Status == SC_RATE_LIMITED && attempt < rateLimitMaxRetries {
				wait := rateLimitBackoff * time.Duration(attempt+1)
				if wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
						return nil, ctx.Err()
					case <-timer.C:
					}
				}
				continue
			}
			return nil, err
		}
		all = append(all, data.Transactions...)
		if len(all) >= data.Total || len(data.Transactions) == 0 {
			break
		}
		pageNo++
	}
	return all, nil
}

type TransactionDetailRequest struct {
	TraceID         string `json:"traceId"`
	BetID           string `json:"betId"`
	FromTime        *int64 `json:"fromTime,omitempty"`
	ToTime          *int64 `json:"toTime,omitempty"`
	Language        string `json:"language,omitempty"`
	DetailURLTTLSec int    `json:"detailUrlTtlSec,omitempty"`
}

type BaccaratRevealedCard struct {
	Suit  int    `json:"suit"`
	Rank  int    `json:"rank"`
	Label string `json:"label"`
}

type TicketAdjustmentItem struct {
	TransactionID string  `json:"transactionId"`
	Direction     string  `json:"direction"`
	Amount        string  `json:"amount"`
	ReasonCode    *string `json:"reasonCode"`
	ReferenceNo   *string `json:"referenceNo"`
	CompletedAt   *int64  `json:"completedAt"`
}

type VerifiedRoundResult struct {
	Outcome      string                 `json:"outcome"`
	PlayerPoints int                    `json:"playerPoints"`
	BankerPoints int                    `json:"bankerPoints"`
	PlayerPair   bool                   `json:"playerPair"`
	BankerPair   bool                   `json:"bankerPair"`
	Natural      bool                   `json:"natural"`
	PlayerCards  []BaccaratRevealedCard `json:"playerCards,omitempty"`
	BankerCards  []BaccaratRevealedCard `json:"bankerCards,omitempty"`
}

type TransactionDetailData struct {
	ReconcileTransactionRow
	DetailURL   string                 `json:"detailUrl,omitempty"`
	RoundResult *VerifiedRoundResult   `json:"roundResult"`
	Adjustments []TicketAdjustmentItem `json:"adjustments,omitempty"`
}

func (c *Client) GetTransactionDetail(ctx context.Context, req TransactionDetailRequest) (*TransactionDetailData, string, error) {
	if strings.TrimSpace(req.BetID) == "" {
		return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "betId is required"}
	}
	if req.FromTime != nil || req.ToTime != nil {
		if req.FromTime == nil || req.ToTime == nil {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "fromTime and toTime must both be set when specified"}
		}
		if *req.FromTime < 0 || *req.ToTime < *req.FromTime || (*req.ToTime-*req.FromTime) > MaxDetailWindowMs {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "detail window must satisfy 0 <= ToTime - FromTime <= 604800000"}
		}
	}
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data TransactionDetailData
	traceID, err := c.postSigned(ctx, "/operator/v1/transaction/detail", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return &data, traceID, nil
}

type ListUnsettledRequest struct {
	TraceID  string `json:"traceId"`
	FromTime *int64 `json:"fromTime,omitempty"`
	ToTime   *int64 `json:"toTime,omitempty"`
	Username string `json:"username,omitempty"`
	TableID  string `json:"tableId,omitempty"`
	PageNo   int    `json:"pageNo,omitempty"`
	PageSize int    `json:"pageSize,omitempty"`
}

func (c *Client) ListUnsettledTransactions(ctx context.Context, req ListUnsettledRequest) (map[string]any, string, error) {
	if req.FromTime != nil || req.ToTime != nil {
		if req.FromTime == nil || req.ToTime == nil {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "fromTime and toTime must both be set when specified"}
		}
		if *req.FromTime < 0 || *req.ToTime < *req.FromTime || (*req.ToTime-*req.FromTime) > MaxDetailWindowMs {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "unsettled window must satisfy 0 <= ToTime - FromTime <= 604800000"}
		}
	}
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data map[string]any
	traceID, err := c.postSigned(ctx, "/operator/v1/transaction/unsettled", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return data, traceID, nil
}

type WalletTransactionStatusRequest struct {
	TraceID       string `json:"traceId"`
	TransactionID string `json:"transactionId,omitempty"`
	BetID         string `json:"betId,omitempty"`
	Username      string `json:"username,omitempty"`
	FromTime      *int64 `json:"fromTime,omitempty"`
	ToTime        *int64 `json:"toTime,omitempty"`
	PageNo        int    `json:"pageNo,omitempty"`
	PageSize      int    `json:"pageSize,omitempty"`
}

type WalletTransactionStatusRow struct {
	TransactionID  string  `json:"transactionId"`
	BetID          string  `json:"betId"`
	RoundID        string  `json:"roundId"`
	Username       string  `json:"username"`
	Family         string  `json:"family"`
	CurrencyCode   string  `json:"currencyCode"`
	GameCode       string  `json:"gameCode"`
	Amount         string  `json:"amount"`
	Status         string  `json:"status"`
	OperatorStatus *string `json:"operatorStatus"`
	Attempts       int     `json:"attempts"`
	AutoRetryCount int     `json:"autoRetryCount"`
	DeadLettered   bool    `json:"deadLettered"`
	CreatedAt      int64   `json:"createdAt"`
	CompletedAt    *int64  `json:"completedAt"`
	RoundStatus    string  `json:"roundStatus"`
}

type WalletTransactionStatusData struct {
	Transactions []WalletTransactionStatusRow `json:"transactions"`
	PageNo       int                          `json:"pageNo"`
	PageSize     int                          `json:"pageSize"`
	Total        int                          `json:"total"`
	HasMore      bool                         `json:"hasMore"`
}

func (c *Client) GetWalletTransactionStatus(ctx context.Context, req WalletTransactionStatusRequest) (map[string]any, string, error) {
	hasTx := strings.TrimSpace(req.TransactionID) != ""
	hasBet := strings.TrimSpace(req.BetID) != ""
	hasUser := strings.TrimSpace(req.Username) != ""
	if !hasTx && !hasBet && !hasUser {
		return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "at least one of transactionId, betId, or username is required"}
	}
	userOnly := hasUser && !hasTx && !hasBet
	hasWindow := req.FromTime != nil || req.ToTime != nil
	if userOnly || hasWindow {
		if req.FromTime == nil || req.ToTime == nil {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "fromTime and toTime must both be set when querying by username alone or specifying a window"}
		}
		if *req.FromTime < 0 || *req.ToTime < *req.FromTime || (userOnly && (*req.ToTime-*req.FromTime) > 86400000) {
			return nil, "", &SdkError{Code: "INVALID_ARGUMENT", Message: "invalid [FromTime, ToTime] window (username query requires <= 86400000 ms)"}
		}
	}
	if strings.TrimSpace(req.TraceID) == "" {
		req.TraceID = newUUIDv4()
	}
	var data map[string]any
	traceID, err := c.postSigned(ctx, "/operator/v1/wallet/transaction-status", req, req.TraceID, &data)
	if err != nil {
		return nil, traceID, err
	}
	return data, traceID, nil
}

// ── 5. Seamless Wallet Webhook Dispatcher & Thread-Safe InMemoryWallet ──────

// MaxWalletBalances is the maximum number of items allowed in WalletResponseData.Balances (v1.7.0).
const MaxWalletBalances = 64

type WalletBalanceItem struct {
	Currency string `json:"currency"`
	Balance  string `json:"balance"`
}

type WalletResponseData struct {
	Username  string              `json:"username,omitempty"`
	Currency  string              `json:"currency,omitempty"`
	Balance   string              `json:"balance"`
	Balances  []WalletBalanceItem `json:"balances,omitempty"`
	Timestamp int64               `json:"timestamp"`
}

type WalletResponse struct {
	TraceID string              `json:"traceId,omitempty"`
	Status  string              `json:"status"`
	Message string              `json:"message,omitempty"`
	Data    *WalletResponseData `json:"data,omitempty"`
}

func normalizeCurrencyCode(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 3 {
		return "", false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return "", false
		}
	}
	return s, true
}

func isValidNonNegativeDecimal(s string) bool {
	if len(s) == 0 {
		return false
	}
	seenDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if seenDot || i == 0 || i == len(s)-1 {
				return false
			}
			seenDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// WalletOK builds a standard SC_OK wallet response envelope.
// Panics if balance is not a non-empty non-negative decimal string matching ^\d+(?:\.\d+)?$,
// so WebhookDispatcher's recover() converts programming bugs into retryable SC_OPERATOR_TIMEOUT
// instead of emitting an invalid SC_OK that would park settlement in HELD.
func WalletOK(traceID, username, currency, balance string, timestamp int64) WalletResponse {
	return WalletOKWithBalances(traceID, username, currency, balance, nil, timestamp)
}

// WalletOKWithBalances builds a v1.7.0 SC_OK wallet response envelope with optional multi-currency data.balances[].
// When balances is nil or empty, data.balances is omitted for full v1.6.0 wire compatibility.
// Panics on invalid balance, non-3-letter currency code, duplicate currency, or >64 items.
func WalletOKWithBalances(traceID, username, currency, balance string, balances []WalletBalanceItem, timestamp int64) WalletResponse {
	if !isValidNonNegativeDecimal(balance) {
		panic("baccarat: WalletOK balance must be a non-empty non-negative decimal string matching ^\\d+(?:\\.\\d+)?$")
	}
	if len(balances) > MaxWalletBalances {
		panic("baccarat: WalletOKWithBalances balances exceeds max 64 items")
	}
	var normalized []WalletBalanceItem
	if len(balances) > 0 {
		seen := make(map[string]bool, len(balances))
		normalized = make([]WalletBalanceItem, 0, len(balances))
		for _, item := range balances {
			code, ok := normalizeCurrencyCode(item.Currency)
			if !ok {
				panic("baccarat: WalletOKWithBalances currency must match ^[A-Z]{3}$")
			}
			if seen[code] {
				panic("baccarat: WalletOKWithBalances duplicate currency: " + code)
			}
			if !isValidNonNegativeDecimal(item.Balance) {
				panic("baccarat: WalletOKWithBalances item balance must be a non-empty non-negative decimal string")
			}
			seen[code] = true
			normalized = append(normalized, WalletBalanceItem{Currency: code, Balance: item.Balance})
		}
	}
	ts := timestamp
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}
	return WalletResponse{
		TraceID: traceID,
		Status:  SC_OK,
		Data: &WalletResponseData{
			Username:  username,
			Currency:  currency,
			Balance:   balance,
			Balances:  normalized,
			Timestamp: ts,
		},
	}
}

// WalletError builds a non-SC_OK wallet error response envelope.
// Empty/whitespace, SC_OK, or unknown status codes are safely coerced to retryable
// SC_OPERATOR_TIMEOUT with a sanitized fallback message so invalid responses never park settlement in HELD.
func WalletError(traceID, status, message string) WalletResponse {
	st := strings.TrimSpace(status)
	msg := message
	if !isValidErrorStatusCode(st) {
		st = SC_OPERATOR_TIMEOUT
		msg = "Temporary wallet handler error"
	}
	return WalletResponse{
		TraceID: traceID,
		Status:  st,
		Message: msg,
	}
}

type WalletAdjustmentHandler interface {
	OnAdjustment(ctx context.Context, req WalletAdjustmentRequest) WalletResponse
}

type WalletHandler interface {
	OnBalance(ctx context.Context, req WalletBalanceRequest) WalletResponse
	OnBet(ctx context.Context, req WalletBetRequest) WalletResponse
	OnBetResult(ctx context.Context, req WalletBetResultRequest) WalletResponse
	OnRollback(ctx context.Context, req WalletRollbackRequest) WalletResponse
}

type AccountBalanceInit struct {
	Currency string
	Balance  string
	Exponent int
}

type AccountInit struct {
	Currency string
	Balance  string
	// Exponent is the currency display decimal precision (e.g. 2 for USD/CNY, 0 for JPY/KRW).
	// NOTE: Go's zero value is 0; for 2-decimal currencies such as USD you MUST explicitly set Exponent: 2.
	Exponent      int
	Tokens        []string
	Disabled      bool
	ExtraBalances []AccountBalanceInit
}

type currencySubAcct struct {
	currency string
	exponent int
	units    *big.Int
}

type walletAcct struct {
	order      []string
	currencies map[string]*currencySubAcct
	tokens     map[string]bool
	disabled   bool
}

type txRecord struct {
	kind  string
	fp    string
	empty bool
}

type betState string

const (
	betStateDeducted   betState = "DEDUCTED"
	betStateSettled    betState = "SETTLED"
	betStateRolledBack betState = "ROLLED_BACK"
)

type betRecord struct {
	txID     string
	username string
	currency string
	stake    *big.Int
	state    betState
}

type InMemoryWallet struct {
	mu           sync.Mutex
	accounts     map[string]*walletAcct
	transactions map[string]txRecord
	deductedBets map[string]*betRecord
}

func NewInMemoryWallet(initial map[string]AccountInit) (*InMemoryWallet, error) {
	w := &InMemoryWallet{
		accounts:     make(map[string]*walletAcct),
		transactions: make(map[string]txRecord),
		deductedBets: make(map[string]*betRecord),
	}
	for u, info := range initial {
		primaryCur, ok := normalizeCurrencyCode(info.Currency)
		if !ok {
			return nil, fmt.Errorf("invalid currency code: %q", info.Currency)
		}
		uVal, err := DecimalToLedgerUnits(info.Balance, info.Exponent, false)
		if err != nil {
			return nil, err
		}
		toks := make(map[string]bool)
		for _, t := range info.Tokens {
			toks[t] = true
		}
		acct := &walletAcct{
			order: []string{primaryCur},
			currencies: map[string]*currencySubAcct{
				primaryCur: {
					currency: primaryCur,
					exponent: info.Exponent,
					units:    uVal,
				},
			},
			tokens:   toks,
			disabled: info.Disabled,
		}
		for _, extra := range info.ExtraBalances {
			ecur, ok := normalizeCurrencyCode(extra.Currency)
			if !ok {
				return nil, fmt.Errorf("invalid extra currency code: %q", extra.Currency)
			}
			eval, err := DecimalToLedgerUnits(extra.Balance, extra.Exponent, false)
			if err != nil {
				return nil, err
			}
			if _, exists := acct.currencies[ecur]; !exists {
				acct.order = append(acct.order, ecur)
			}
			acct.currencies[ecur] = &currencySubAcct{
				currency: ecur,
				exponent: extra.Exponent,
				units:    eval,
			}
		}
		w.accounts[u] = acct
	}
	return w, nil
}

func (w *InMemoryWallet) AddCurrency(username, currency, balance string, exponent int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	a, ok := w.accounts[username]
	if !ok {
		return fmt.Errorf("unknown account %q", username)
	}
	code, ok := normalizeCurrencyCode(currency)
	if !ok {
		return fmt.Errorf("invalid currency code: %q", currency)
	}
	units, err := DecimalToLedgerUnits(balance, exponent, false)
	if err != nil {
		return err
	}
	if _, exists := a.currencies[code]; !exists {
		a.order = append(a.order, code)
	}
	a.currencies[code] = &currencySubAcct{
		currency: code,
		exponent: exponent,
		units:    units,
	}
	return nil
}

func (w *InMemoryWallet) SetDisabled(username string, disabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if a, ok := w.accounts[username]; ok {
		a.disabled = disabled
	}
}

func (w *InMemoryWallet) okResp(traceID, username string, a *walletAcct, sub *currencySubAcct, includeBalances bool) WalletResponse {
	bal, _ := LedgerUnitsToDecimal(sub.units, sub.exponent)
	if includeBalances && len(a.order) > 1 {
		items := make([]WalletBalanceItem, 0, len(a.order))
		for _, code := range a.order {
			c := a.currencies[code]
			cb, _ := LedgerUnitsToDecimal(c.units, c.exponent)
			items = append(items, WalletBalanceItem{Currency: c.currency, Balance: cb})
		}
		return WalletOKWithBalances(traceID, username, sub.currency, bal, items, 0)
	}
	return WalletOK(traceID, username, sub.currency, bal, 0)
}

func (w *InMemoryWallet) OnBalance(_ context.Context, req WalletBalanceRequest) WalletResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	username := strings.TrimSpace(req.Username)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if username == "" || currency == "" {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "username and currency are required"}
	}
	a, ok := w.accounts[username]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_NOT_EXISTS, Message: "user not exists"}
	}
	sub, ok := a.currencies[currency]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_WRONG_CURRENCY, Message: "wrong currency"}
	}
	if a.disabled {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_DISABLED, Message: "user disabled"}
	}
	if len(a.tokens) > 0 && !a.tokens[req.Token] {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_TOKEN, Message: "invalid token"}
	}
	return w.okResp(req.TraceID, username, a, sub, true)
}

func (w *InMemoryWallet) OnBet(_ context.Context, req WalletBetRequest) WalletResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	txID := strings.TrimSpace(req.TransactionID)
	betID := strings.TrimSpace(req.BetID)
	username := strings.TrimSpace(req.Username)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if txID == "" || betID == "" || username == "" || currency == "" || strings.TrimSpace(req.Amount) == "" {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "missing required bet fields"}
	}
	a, ok := w.accounts[username]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_NOT_EXISTS}
	}
	sub, ok := a.currencies[currency]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_WRONG_CURRENCY}
	}
	fp := BetFingerprint(req)
	if prior, exists := w.transactions[txID]; exists {
		if prior.kind != "BET" || prior.fp != fp {
			return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "conflicting bet"}
		}
		return w.okResp(req.TraceID, username, a, sub, false)
	}
	if _, dupBet := w.deductedBets[betID]; dupBet {
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "duplicate betId"}
	}
	if a.disabled {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_DISABLED}
	}
	if len(a.tokens) > 0 && !a.tokens[req.Token] {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_TOKEN}
	}
	stake, err := DecimalToLedgerUnits(req.Amount, sub.exponent, false)
	if err != nil || stake.Sign() <= 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "invalid bet amount"}
	}
	if sub.units.Cmp(stake) < 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INSUFFICIENT_FUNDS, Message: "insufficient funds"}
	}
	sub.units.Sub(sub.units, stake)
	w.transactions[txID] = txRecord{kind: "BET", fp: fp}
	w.deductedBets[betID] = &betRecord{
		txID:     txID,
		username: username,
		currency: sub.currency,
		stake:    new(big.Int).Set(stake),
		state:    betStateDeducted,
	}
	return w.okResp(req.TraceID, username, a, sub, false)
}

func (w *InMemoryWallet) OnBetResult(_ context.Context, req WalletBetResultRequest) WalletResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	txID := strings.TrimSpace(req.TransactionID)
	betID := strings.TrimSpace(req.BetID)
	username := strings.TrimSpace(req.Username)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if txID == "" || betID == "" || username == "" || currency == "" || strings.TrimSpace(req.WinAmount) == "" || strings.TrimSpace(req.BetAmount) == "" {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "missing required bet_result fields"}
	}
	a, ok := w.accounts[username]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_NOT_EXISTS}
	}
	sub, ok := a.currencies[currency]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_WRONG_CURRENCY}
	}
	fp := BetResultFingerprint(req)
	if prior, exists := w.transactions[txID]; exists {
		if prior.kind != "SETTLE" || prior.fp != fp {
			return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "conflicting bet_result"}
		}
		return w.okResp(req.TraceID, username, a, sub, false)
	}
	orig, existed := w.deductedBets[betID]
	if !existed {
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_NOT_EXISTS}
	}
	betAmt, errBet := DecimalToLedgerUnits(req.BetAmount, sub.exponent, false)
	winAmt, errWin := DecimalToLedgerUnits(req.WinAmount, sub.exponent, false)
	if errBet != nil || errWin != nil || orig.username != username || orig.currency != sub.currency || orig.stake.Cmp(betAmt) != 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "bet_result mismatch"}
	}
	if orig.state != betStateDeducted {
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "betId already finalized"}
	}
	sub.units.Add(sub.units, winAmt)
	orig.state = betStateSettled
	w.transactions[txID] = txRecord{kind: "SETTLE", fp: fp}
	return w.okResp(req.TraceID, username, a, sub, false)
}

func (w *InMemoryWallet) OnRollback(_ context.Context, req WalletRollbackRequest) WalletResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	txID := strings.TrimSpace(req.TransactionID)
	betID := strings.TrimSpace(req.BetID)
	username := strings.TrimSpace(req.Username)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if txID == "" || betID == "" || username == "" || currency == "" || strings.TrimSpace(req.Amount) == "" {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "missing required rollback fields"}
	}
	a, ok := w.accounts[username]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_NOT_EXISTS}
	}
	sub, ok := a.currencies[currency]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_WRONG_CURRENCY}
	}
	fp := RollbackFingerprint(req)
	if prior, exists := w.transactions[txID]; exists {
		if prior.kind != "ROLLBACK" || prior.fp != fp {
			return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "conflicting rollback"}
		}
		if prior.empty {
			return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_NOT_EXISTS, Message: "never deducted"}
		}
		return w.okResp(req.TraceID, username, a, sub, false)
	}
	refund, err := DecimalToLedgerUnits(req.Amount, sub.exponent, false)
	if err != nil || refund.Sign() <= 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "invalid rollback amount"}
	}
	orig, existed := w.deductedBets[betID]
	if !existed {
		w.transactions[txID] = txRecord{kind: "ROLLBACK", fp: fp, empty: true}
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_NOT_EXISTS, Message: "never deducted"}
	}
	if orig.username != username || orig.currency != sub.currency || orig.stake.Cmp(refund) != 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "rollback mismatch"}
	}
	if orig.state != betStateDeducted {
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "betId already finalized"}
	}
	sub.units.Add(sub.units, refund)
	orig.state = betStateRolledBack
	w.transactions[txID] = txRecord{kind: "ROLLBACK", fp: fp}
	return w.okResp(req.TraceID, username, a, sub, false)
}

func (w *InMemoryWallet) OnAdjustment(_ context.Context, req WalletAdjustmentRequest) WalletResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	txID := strings.TrimSpace(req.TransactionID)
	betID := strings.TrimSpace(req.BetID)
	username := strings.TrimSpace(req.Username)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	direction := strings.ToUpper(strings.TrimSpace(req.Direction))
	reasonCode := strings.TrimSpace(req.ReasonCode)
	if txID == "" || betID == "" || username == "" || currency == "" || reasonCode == "" || strings.TrimSpace(req.Amount) == "" || (direction != "CREDIT" && direction != "DEBIT") {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "missing or invalid adjustment fields"}
	}
	a, ok := w.accounts[username]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_USER_NOT_EXISTS}
	}
	sub, ok := a.currencies[currency]
	if !ok {
		return WalletResponse{TraceID: req.TraceID, Status: SC_WRONG_CURRENCY}
	}
	fp := AdjustmentFingerprint(req)
	if prior, exists := w.transactions[txID]; exists {
		if prior.kind != "ADJUSTMENT" || prior.fp != fp {
			return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_DUPLICATED, Message: "conflicting adjustment"}
		}
		return w.okResp(req.TraceID, username, a, sub, false)
	}
	orig, existed := w.deductedBets[betID]
	if !existed {
		return WalletResponse{TraceID: req.TraceID, Status: SC_TRANSACTION_NOT_EXISTS}
	}
	if orig.username != username || orig.currency != sub.currency {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "adjustment mismatch"}
	}
	adjUnits, err := DecimalToLedgerUnits(req.Amount, sub.exponent, false)
	if err != nil || adjUnits.Sign() <= 0 {
		return WalletResponse{TraceID: req.TraceID, Status: SC_INVALID_REQUEST, Message: "invalid adjustment amount"}
	}
	if direction == "DEBIT" {
		if sub.units.Cmp(adjUnits) < 0 {
			return WalletResponse{TraceID: req.TraceID, Status: SC_INSUFFICIENT_FUNDS, Message: "insufficient funds"}
		}
		sub.units.Sub(sub.units, adjUnits)
	} else {
		sub.units.Add(sub.units, adjUnits)
	}
	w.transactions[txID] = txRecord{kind: "ADJUSTMENT", fp: fp}
	return w.okResp(req.TraceID, username, a, sub, false)
}

type WebhookDispatcher struct {
	apiKey     string
	hmacSecret string
	wallet     WalletHandler
}

func NewWebhookDispatcher(apiKey, hmacSecret string, wallet WalletHandler) (*WebhookDispatcher, error) {
	if strings.TrimSpace(apiKey) == "" || hmacSecret == "" || wallet == nil {
		return nil, errors.New("apiKey, hmacSecret, and wallet handler are required")
	}
	return &WebhookDispatcher{
		apiKey:     strings.TrimSpace(apiKey),
		hmacSecret: hmacSecret,
		wallet:     wallet,
	}, nil
}

func extractTraceHint(rawBody []byte) string {
	head := rawBody
	if len(head) > 1024 {
		head = head[:1024]
	}
	if m := traceHintRe.FindSubmatch(head); len(m) == 2 {
		return string(m[1])
	}
	return ""
}

func (d *WebhookDispatcher) HandleRaw(ctx context.Context, routePath, apiKeyHeader, sigHeader string, rawBody []byte) (resp WalletResponse) {
	if len(rawBody) > MaxWebhookBodyBytes {
		return WalletResponse{Status: SC_INVALID_REQUEST, Message: "request body exceeds 1 MiB limit"}
	}

	// Verify X-API-Key & X-Signature over raw bytes BEFORE JSON unmarshaling!
	if st := VerifyWebhookHeaders(apiKeyHeader, sigHeader, rawBody, d.apiKey, d.hmacSecret); st != SC_OK {
		return WalletResponse{TraceID: extractTraceHint(rawBody), Status: st, Message: "auth/signature check failed"}
	}

	if !utf8.Valid(rawBody) {
		return WalletResponse{Status: SC_INVALID_REQUEST, Message: "request body must be valid UTF-8"}
	}

	if !isJSONObjectBytes(rawBody) {
		return WalletResponse{Status: SC_INVALID_REQUEST, Message: "request body must be a JSON object"}
	}

	var traceProbe struct {
		TraceID string `json:"traceId"`
	}
	_ = json.Unmarshal(rawBody, &traceProbe)
	traceID := strings.TrimSpace(traceProbe.TraceID)
	if runes := []rune(traceID); len(runes) > 128 {
		traceID = string(runes[:128])
	}

	defer func() {
		if r := recover(); r != nil {
			resp = WalletError(traceID, SC_OPERATOR_TIMEOUT, "Temporary wallet handler error")
		}
	}()

	clean := strings.TrimRight(strings.SplitN(routePath, "?", 2)[0], "/")
	switch {
	case strings.HasSuffix(clean, "/wallet/balance"):
		var req WalletBalanceRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "invalid JSON"}
		}
		return d.wallet.OnBalance(ctx, req)
	case strings.HasSuffix(clean, "/wallet/bet"):
		var req WalletBetRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "invalid JSON"}
		}
		return d.wallet.OnBet(ctx, req)
	case strings.HasSuffix(clean, "/wallet/bet_result"):
		var req WalletBetResultRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "invalid JSON"}
		}
		return d.wallet.OnBetResult(ctx, req)
	case strings.HasSuffix(clean, "/wallet/rollback"):
		var req WalletRollbackRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "invalid JSON"}
		}
		return d.wallet.OnRollback(ctx, req)
	case strings.HasSuffix(clean, "/wallet/adjustment"):
		adjHandler, ok := d.wallet.(WalletAdjustmentHandler)
		if !ok {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "OnAdjustment not implemented"}
		}
		var req WalletAdjustmentRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "invalid JSON"}
		}
		return adjHandler.OnAdjustment(ctx, req)
	default:
		return WalletResponse{TraceID: traceID, Status: SC_INVALID_REQUEST, Message: "unknown wallet route"}
	}
}

func (d *WebhookDispatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"status":"SC_INVALID_REQUEST","message":"method not allowed"}`))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxWebhookBodyBytes+1))
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"SC_INVALID_REQUEST","message":"failed to read body"}`))
		return
	}
	apiKeyHeader := ""
	if vals := r.Header.Values("X-API-Key"); len(vals) == 1 {
		apiKeyHeader = vals[0]
	}
	sigHeader := ""
	if vals := r.Header.Values("X-Signature"); len(vals) == 1 {
		sigHeader = vals[0]
	}
	resp := d.HandleRaw(r.Context(), r.URL.Path, apiKeyHeader, sigHeader, raw)
	out, _ := marshalNoEscapeHTML(resp)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}
