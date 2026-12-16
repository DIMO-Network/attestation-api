package app

import (
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/server-garage/pkg/fibercommon/jwtmiddleware"
	"github.com/DIMO-Network/token-exchange-api/pkg/tokenclaims"
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestAssetOnChain(t *testing.T) {
	for asset, want := range map[string]int{
		"did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1": fiber.StatusOK,
		"did:erc721:1:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1":   fiber.StatusUnauthorized,
		"not-a-did": fiber.StatusUnauthorized,
	} {
		app := fiber.New()
		app.Get("/", func(c *fiber.Ctx) error {
			c.Locals(jwtmiddleware.TokenClaimsKey, &jwt.Token{Claims: &tokenclaims.Token{CustomClaims: tokenclaims.CustomClaims{Asset: asset}}})
			return c.Next()
		}, assetOnChain(137), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
		resp, err := app.Test(httptest.NewRequest("GET", "/", nil))
		require.NoError(t, err)
		require.Equal(t, want, resp.StatusCode, asset)
	}
}
