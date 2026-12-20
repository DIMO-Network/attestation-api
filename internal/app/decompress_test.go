package app

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/attestation-api/internal/config"
	"github.com/DIMO-Network/attestation-api/internal/controllers/httphandlers"
	"github.com/DIMO-Network/server-garage/pkg/fibercommon"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestHTTPServerBoundsDecompressedBody(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer jwks.Close()

	logger := zerolog.Nop()
	app := setupHttpServer(&logger, &config.Settings{TokenExchangeJWTKeySetURL: jwks.URL}, &httphandlers.HTTPController{})

	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	_, err := zw.Write(make([]byte, fibercommon.DefaultMaxDecompressedBodyBytes+1))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	req := httptest.NewRequest(fiber.MethodPost, "/v2/attestation/vin/1", &body)
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	req.Header.Set(fiber.HeaderContentEncoding, "gzip")
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusRequestEntityTooLarge, resp.StatusCode)
}
