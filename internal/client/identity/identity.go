// Package identity provides functionality to interact with the identity GraphQL API.
package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/DIMO-Network/attestation-api/internal/models"
	"github.com/DIMO-Network/cloudevent"
	"github.com/ethereum/go-ethereum/common"
)

// Service interacts with the identity GraphQL API.
type Service struct {
	httpClient      *http.Client
	apiQueryURL     string
	aftermarketAddr common.Address
	SyntheticAddr   common.Address
}

// NewService creates a new instance of Service with optional TLS certificate pool.
func NewService(apiBaseURL string, aftermarketAddr, SyntheticAddr string, certPool *x509.CertPool) (*Service, error) {
	// Configure HTTP client with optional TLS certificate pool.
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		// Keep up to 100 idle connections per host. Without MaxIdleConnsPerHost
		// the transport keeps 2, and every connection past that is closed after
		// one request and redialed for the next.
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    certPool,
			},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	path, err := url.JoinPath(apiBaseURL, "query")
	if err != nil {
		return nil, fmt.Errorf("create idenitiy URL: %w", err)
	}
	if !common.IsHexAddress(aftermarketAddr) {
		return nil, fmt.Errorf("invalid aftermarket address: %s", aftermarketAddr)
	}
	if !common.IsHexAddress(SyntheticAddr) {
		return nil, fmt.Errorf("invalid Synthetic address: %s", SyntheticAddr)
	}
	return &Service{
		apiQueryURL:     path,
		httpClient:      httpClient,
		aftermarketAddr: common.HexToAddress(aftermarketAddr),
		SyntheticAddr:   common.HexToAddress(SyntheticAddr),
	}, nil
}

// GetVehicleInfo fetches vehicle information from the identity API.
func (s *Service) GetVehicleInfo(ctx context.Context, vehicleDID cloudevent.ERC721DID) (*models.VehicleInfo, error) {
	requestBody := map[string]any{
		"query": query,
		"variables": map[string]any{
			"tokenId": vehicleDID.TokenID,
		},
	}

	reqBytes, err := json.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal GraphQL request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.apiQueryURL, bytes.NewBuffer(reqBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create GraphQL request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send GraphQL request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // ignore error

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read GraphQL response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("non-200 response from GraphQL API %d; %s", resp.StatusCode, string(bodyBytes))
	}

	var respBody graphQLResponse
	if err := json.Unmarshal(bodyBytes, &respBody); err != nil {
		return nil, fmt.Errorf("failed to unmarshal GraphQL response: %w", err)
	}

	if len(respBody.Errors) > 0 {
		return nil, fmt.Errorf("GraphQL API error: %s", respBody.Errors[0].Message)
	}

	var pairedDevices []models.PairedDevice
	if respBody.Data.Vehicle.AftermarketDevice != nil {
		did, err := cloudevent.DecodeERC721DID(respBody.Data.Vehicle.AftermarketDevice.TokenDID)
		if err != nil {
			return nil, fmt.Errorf("failed to parse DID: %w", err)
		}
		pairedDevices = append(pairedDevices, models.PairedDevice{
			DID:              did,
			Type:             models.DeviceTypeAftermarket,
			ManufacturerName: respBody.Data.Vehicle.AftermarketDevice.Manufacturer.Name,
		})
	}
	if respBody.Data.Vehicle.SyntheticDevice != nil {
		did, err := cloudevent.DecodeERC721DID(respBody.Data.Vehicle.SyntheticDevice.TokenDID)
		if err != nil {
			return nil, fmt.Errorf("failed to parse DID: %w", err)
		}
		pairedDevices = append(pairedDevices, models.PairedDevice{
			DID:  did,
			Type: models.DeviceTypeSynthetic,
		})
	}
	if respBody.Data.Vehicle.Definition == nil || respBody.Data.Vehicle.Definition.ID.value == nil {
		return nil, fmt.Errorf("vehicle is missing definition ID")
	}
	vehicleInfo := &models.VehicleInfo{
		DID:           vehicleDID,
		PairedDevices: pairedDevices,
		NameSlug:      *respBody.Data.Vehicle.Definition.ID.value,
	}
	return vehicleInfo, nil
}
