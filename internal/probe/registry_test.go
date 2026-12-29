package probe

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"anbo-alert/internal/domain"
)

func TestRegistryValidateWrapsErrInvalidInput(t *testing.T) {
	reg := NewRegistry(Options{DefaultTimeout: time.Second})
	cases := []struct {
		typ domain.MonitorType
		raw string
	}{
		{domain.TypeHTTP, `{"url":"example.com"}`},
		{domain.TypeICMP, `{}`},
		{domain.TypeClashProxy, `{}`},
		{domain.TypeTCP, `{"host":"127.0.0.1"}`},
	}
	for _, tc := range cases {
		err := reg.Validate(tc.typ, json.RawMessage(tc.raw))
		if err == nil {
			t.Fatalf("%s with %s unexpectedly succeeded", tc.typ, tc.raw)
		}
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("%s error should wrap domain.ErrInvalidInput, got: %v", tc.typ, err)
		}
	}
}
