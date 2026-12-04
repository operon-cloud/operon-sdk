package apierrors

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// APIError describes the structured error payloads emitted by Operon services.
type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RequestID  string `json:"request_id,omitempty"`
}

// Error satisfies the error interface so callers can surface platform failures directly.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Code != "" {
		return fmt.Sprintf("operon: %s (%s)", e.Message, e.Code)
	}
	return fmt.Sprintf("operon: %s", e.Message)
}

// Decode converts an HTTP error response body into an APIError instance.
func Decode(resp *http.Response) (*APIError, error) {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read error response: %w", err)
	}

	apiErr := &APIError{StatusCode: resp.StatusCode}
	if len(body) == 0 {
		apiErr.Message = resp.Status
		return apiErr, nil
	}

	payload := struct {
		*APIError
		RequestID json.RawMessage `json:"request_id"`
	}{APIError: apiErr}
	if err := json.Unmarshal(body, &payload); err != nil {
		apiErr.Message = string(body)
		return apiErr, nil
	}
	if len(payload.RequestID) != 0 {
		// Older or malformed metadata must not hide the platform error message.
		_ = json.Unmarshal(payload.RequestID, &apiErr.RequestID)
	}

	if apiErr.Message == "" {
		apiErr.Message = resp.Status
	}
	return apiErr, nil
}
