package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

func paddleSignature(secret string, body []byte, timestamp int64) string {
	seconds := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(seconds + ":" + string(body)))
	return "ts=" + seconds + ";h1=" + hex.EncodeToString(mac.Sum(nil))
}
