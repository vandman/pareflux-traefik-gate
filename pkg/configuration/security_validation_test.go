// SPDX-License-Identifier: Apache-2.0
// FR: Exige les validations communes avant tout appel aux services externes, y compris alone.
// EN: Requires common validation before external calls, including in alone mode.
// Called by: go test; Calls: ValidateParams.
package configuration

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
)

// TestAloneCommonValidation rejects invalid templates, secret files and log settings.
// FR: Les réglages CAPI ne permettent pas de sauter les contrôles locaux.
// EN: CAPI settings cannot skip local checks.
// Called by: go test; Calls: ValidateParams.
func TestAloneCommonValidation(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	missing := filepath.Join(t.TempDir(), "missing")
	for _, change := range []func(*Config){
		func(c *Config) { c.LogLevel = "invalid" },
		func(c *Config) { c.CaptchaProvider = TurnstileProvider; c.CaptchaHTMLFilePath = missing },
		func(c *Config) { c.BanHTMLFilePath = missing },
		func(c *Config) { c.CrowdsecAppsecKeyFile = missing },
		func(c *Config) { c.CrowdsecAppsecHost = "invalid host" },
	} {
		c := New()
		c.CrowdsecMode = AloneMode
		change(c)
		if err := ValidateParams(c, log); err == nil {
			t.Fatal("alone skipped common validation")
		}
	}
	c := New()
	c.CrowdsecMode = AloneMode
	if err := ValidateParams(c, log); err != nil {
		t.Fatal("valid alone configuration rejected", err)
	}
}
