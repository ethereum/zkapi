package zkapi

import (
	"net/http"
	"strings"
	"testing"
)

func TestErrorMessageDistinguishesWalletBusyFromPendingLease(t *testing.T) {
	busy := (&Error{Status: http.StatusConflict, Code: "wallet_busy"}).Error()
	if !strings.Contains(busy, "wallet is busy") || strings.Contains(busy, "pending lease") {
		t.Fatalf("wallet_busy message = %q", busy)
	}
	for _, code := range []string{"pending_request", "lease_pending"} {
		msg := (&Error{Status: http.StatusConflict, Code: code}).Error()
		if !strings.Contains(msg, "pending lease") {
			t.Errorf("%s message = %q", code, msg)
		}
	}
	settlement := (&Error{Status: http.StatusConflict, Code: "pending_settlement"}).Error()
	if !strings.Contains(settlement, "pending settlement") {
		t.Errorf("pending_settlement message = %q", settlement)
	}
}
