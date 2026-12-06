// SPDX-License-Identifier: Apache-2.0

// /////////////////////////////////////////////////////////////////////////////
// PareFlux derived source file
// FR: Fichier dérivé du plugin CrowdSec Traefik v1.6.0 et adapté à PareFlux
//
//	sous Apache-2.0 sans dépendance GPL-3.0.
//
// EN: File derived from CrowdSec Traefik Plugin v1.6.0 and adapted for
//
//	PareFlux under Apache-2.0 without a GPL-3.0 dependency.
//
// Called by: PareFlux Gate runtime or tests
// Calls: package-specific collaborators
// /////////////////////////////////////////////////////////////////////////////
// Package configuration implements plugin Config, default Config values and validation param functions.
package configuration

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	ip "github.com/vandman/pareflux-traefik-gate/pkg/ip"
)

// Enums for crowdsec mode.
const (
	AloneMode         = "alone"
	StreamMode        = "stream"
	LiveMode          = "live"
	NoneMode          = "none"
	AppsecMode        = "appsec"
	HTTPS             = "https"
	HTTP              = "http"
	LogDEBUG          = "DEBUG"
	LogINFO           = "INFO"
	LogWARN           = "WARN"
	LogERROR          = "ERROR"
	ReasonTECH        = "TECHNICAL_ISSUE"
	ReasonLAPI        = "LAPI"
	ReasonAPPSEC      = "APPSEC"
	HcaptchaProvider  = "hcaptcha"
	RecaptchaProvider = "recaptcha"
	TurnstileProvider = "turnstile"
	CustomProvider    = "custom"
)

// Config the plugin configuration.
// AppsecBodyException authorizes partial body inspection only for a named route and methods.
// FR: Les domaines sont configurés par le déploiement, jamais intégrés au plugin.
// EN: Domains are deployment inputs, never compiled into the plugin.
// Called by: Config; Calls: none.
type AppsecBodyException struct {
	Host       string   `json:"host"`
	PathRegexp string   `json:"pathRegexp"`
	Methods    []string `json:"methods"`
}

type Config struct {
	CrowdsecAppsecReadTimeoutSeconds     int64                 `json:"crowdsecAppsecReadTimeoutSeconds,omitempty"`
	CrowdsecAppsecMaxConcurrentPerClient int64                 `json:"crowdsecAppsecMaxConcurrentPerClient,omitempty"`
	CrowdsecAppsecBodyExceptions         []AppsecBodyException `json:"crowdsecAppsecBodyExceptions,omitempty"`

	DashboardDiscoveryKey                      string   `json:"dashboardDiscoveryKey,omitempty"`
	DashboardDiscoveryKeyFile                  string   `json:"dashboardDiscoveryKeyFile,omitempty"`
	DashboardRegistrationAllowed               bool     `json:"dashboardRegistrationAllowed,omitempty"`
	CrowdsecAppsecBodyLimitAction              string   `json:"crowdsecAppsecBodyLimitAction,omitempty"`
	StreamDecisionCapacity                     int64    `json:"streamDecisionCapacity,omitempty"`
	FailureGraceSeconds                        int64    `json:"failureGraceSeconds,omitempty"`
	DashboardHealthURL                         string   `json:"dashboardHealthURL,omitempty"`
	DashboardIntegration                       bool     `json:"dashboardIntegration,omitempty"`
	DashboardLinkURL                           string   `json:"dashboardLinkURL,omitempty"`
	DashboardHost                              string   `json:"dashboardHost,omitempty"`
	Enabled                                    bool     `json:"enabled,omitempty"`
	LogLevel                                   string   `json:"logLevel,omitempty"`
	LogFormat                                  string   `json:"logFormat,omitempty"`
	LogFilePath                                string   `json:"logFilePath,omitempty"`
	CrowdsecMode                               string   `json:"crowdsecMode,omitempty"`
	CrowdsecAppsecEnabled                      bool     `json:"crowdsecAppsecEnabled,omitempty"`
	CrowdsecAppsecScheme                       string   `json:"crowdsecAppsecScheme,omitempty"`
	CrowdsecAppsecHost                         string   `json:"crowdsecAppsecHost,omitempty"`
	CrowdsecAppsecPath                         string   `json:"crowdsecAppsecPath,omitempty"`
	CrowdsecAppsecKey                          string   `json:"crowdsecAppsecKey,omitempty"`
	CrowdsecAppsecKeyFile                      string   `json:"crowdsecAppsecKeyFile,omitempty"`
	CrowdsecAppsecTLSInsecureVerify            bool     `json:"crowdsecAppsecTlsInsecureVerify,omitempty"`
	CrowdsecAppsecTLSCertificateAuthority      string   `json:"crowdsecAppsecTlsCertificateAuthority,omitempty"`
	CrowdsecAppsecTLSCertificateAuthorityFile  string   `json:"crowdsecAppsecTlsCertificateAuthorityFile,omitempty"`
	CrowdsecAppsecTLSCertificateBouncer        string   `json:"crowdsecAppsecTlsCertificateBouncer,omitempty"`
	CrowdsecAppsecTLSCertificateBouncerFile    string   `json:"crowdsecAppsecTlsCertificateBouncerFile,omitempty"`
	CrowdsecAppsecTLSCertificateBouncerKey     string   `json:"crowdsecAppsecTlsCertificateBouncerKey,omitempty"`
	CrowdsecAppsecTLSCertificateBouncerKeyFile string   `json:"crowdsecAppsecTlsCertificateBouncerKeyFile,omitempty"`
	CrowdsecAppsecFailureBlock                 bool     `json:"crowdsecAppsecFailureBlock,omitempty"`
	CrowdsecAppsecUnreachableBlock             bool     `json:"crowdsecAppsecUnreachableBlock,omitempty"`
	CrowdsecAppsecBodyLimit                    int64    `json:"crowdsecAppsecBodyLimit,omitempty"`
	CrowdsecAppsecBodyExcludedContentTypes     []string `json:"crowdsecAppsecBodyExcludedContentTypes,omitempty"`
	CrowdsecAppsecTimeoutSeconds               int64    `json:"crowdsecAppsecTimeoutSeconds,omitempty"`
	CrowdsecLapiScheme                         string   `json:"crowdsecLapiScheme,omitempty"`
	CrowdsecLapiHost                           string   `json:"crowdsecLapiHost,omitempty"`
	CrowdsecLapiPath                           string   `json:"crowdsecLapiPath,omitempty"`
	CrowdsecLapiKey                            string   `json:"crowdsecLapiKey,omitempty"`
	CrowdsecLapiKeyFile                        string   `json:"crowdsecLapiKeyFile,omitempty"`
	CrowdsecLapiTLSInsecureVerify              bool     `json:"crowdsecLapiTlsInsecureVerify,omitempty"`
	CrowdsecLapiTLSCertificateAuthority        string   `json:"crowdsecLapiTlsCertificateAuthority,omitempty"`
	CrowdsecLapiTLSCertificateAuthorityFile    string   `json:"crowdsecLapiTlsCertificateAuthorityFile,omitempty"`
	CrowdsecLapiTLSCertificateBouncer          string   `json:"crowdsecLapiTlsCertificateBouncer,omitempty"`
	CrowdsecLapiTLSCertificateBouncerFile      string   `json:"crowdsecLapiTlsCertificateBouncerFile,omitempty"`
	CrowdsecLapiTLSCertificateBouncerKey       string   `json:"crowdsecLapiTlsCertificateBouncerKey,omitempty"`
	CrowdsecLapiTLSCertificateBouncerKeyFile   string   `json:"crowdsecLapiTlsCertificateBouncerKeyFile,omitempty"`
	CrowdsecStreamUnreachableBlock             bool     `json:"crowdsecStreamUnreachableBlock,omitempty"`
	CrowdsecCapiMachineID                      string   `json:"crowdsecCapiMachineId,omitempty"`
	CrowdsecCapiMachineIDFile                  string   `json:"crowdsecCapiMachineIdFile,omitempty"`
	CrowdsecCapiPassword                       string   `json:"crowdsecCapiPassword,omitempty"`
	CrowdsecCapiPasswordFile                   string   `json:"crowdsecCapiPasswordFile,omitempty"`
	CrowdsecCapiScenarios                      []string `json:"crowdsecCapiScenarios,omitempty"`
	UpdateIntervalSeconds                      int64    `json:"updateIntervalSeconds,omitempty"`
	MetricsUpdateIntervalSeconds               int64    `json:"metricsUpdateIntervalSeconds,omitempty"`
	UpdateMaxFailure                           int64    `json:"updateMaxFailure,omitempty"`
	DefaultDecisionSeconds                     int64    `json:"defaultDecisionSeconds,omitempty"`
	RemediationStatusCode                      int      `json:"remediationStatusCode,omitempty"`
	HTTPTimeoutSeconds                         int64    `json:"httpTimeoutSeconds,omitempty"`
	TraceHeadersCustomName                     string   `json:"traceHeadersCustomName,omitempty"`
	RemediationHeadersCustomName               string   `json:"remediationHeadersCustomName,omitempty"`
	ForwardedHeadersCustomName                 string   `json:"forwardedHeadersCustomName,omitempty"`
	ForwardedHeadersTrustedIPs                 []string `json:"forwardedHeadersTrustedIps,omitempty"`
	ClientTrustedIPs                           []string `json:"clientTrustedIps,omitempty"`
	RedisCacheEnabled                          bool     `json:"redisCacheEnabled,omitempty"`
	RedisCacheHost                             string   `json:"redisCacheHost,omitempty"`
	RedisCachePassword                         string   `json:"redisCachePassword,omitempty"`
	RedisCachePasswordFile                     string   `json:"redisCachePasswordFile,omitempty"`
	RedisCacheDatabase                         string   `json:"redisCacheDatabase,omitempty"`
	RedisCacheUnreachableBlock                 bool     `json:"redisCacheUnreachableBlock,omitempty"`
	BanHTMLFilePath                            string   `json:"banHtmlFilePath,omitempty"`
	CaptchaHTMLFilePath                        string   `json:"captchaHtmlFilePath,omitempty"`
	CaptchaProvider                            string   `json:"captchaProvider,omitempty"`
	CaptchaCustomJsURL                         string   `json:"captchaCustomJsUrl,omitempty"`
	CaptchaCustomValidateURL                   string   `json:"captchaCustomValidateUrl,omitempty"`
	CaptchaCustomKey                           string   `json:"captchaCustomKey,omitempty"`
	CaptchaCustomResponse                      string   `json:"captchaCustomResponse,omitempty"`
	CaptchaSiteKey                             string   `json:"captchaSiteKey,omitempty"`
	CaptchaSiteKeyFile                         string   `json:"captchaSiteKeyFile,omitempty"`
	CaptchaSecretKey                           string   `json:"captchaSecretKey,omitempty"`
	CaptchaSecretKeyFile                       string   `json:"captchaSecretKeyFile,omitempty"`
	CaptchaGracePeriodSeconds                  int64    `json:"captchaGracePeriodSeconds,omitempty"`
}

func contains(source []string, target string) bool {
	for _, item := range source {
		if item == target {
			return true
		}
	}
	return false
}

// New creates the default plugin configuration.
func New() *Config {
	return &Config{
		Enabled:                                false,
		LogLevel:                               LogINFO,
		LogFormat:                              "common",
		LogFilePath:                            "",
		CrowdsecMode:                           LiveMode,
		CrowdsecAppsecEnabled:                  false,
		CrowdsecAppsecFailureBlock:             true,
		CrowdsecAppsecUnreachableBlock:         true,
		CrowdsecAppsecBodyLimit:                1048576,
		CrowdsecAppsecBodyLimitAction:          "reject",
		CrowdsecAppsecBodyExcludedContentTypes: []string{},
		CrowdsecAppsecTimeoutSeconds:           3,
		CrowdsecAppsecReadTimeoutSeconds:       0,
		CrowdsecAppsecMaxConcurrentPerClient:   4,
		CrowdsecAppsecScheme:                   "",
		CrowdsecAppsecHost:                     "crowdsec:7422",
		CrowdsecAppsecPath:                     "/",
		CrowdsecAppsecKey:                      "",
		CrowdsecAppsecTLSInsecureVerify:        false,
		CrowdsecLapiScheme:                     HTTP,
		CrowdsecLapiHost:                       "crowdsec:8080",
		CrowdsecLapiPath:                       "/",
		CrowdsecLapiKey:                        "",
		CrowdsecLapiTLSInsecureVerify:          false,
		CrowdsecStreamUnreachableBlock:         true,
		UpdateIntervalSeconds:                  60,
		MetricsUpdateIntervalSeconds:           600,
		UpdateMaxFailure:                       3,
		StreamDecisionCapacity:                 262144,
		FailureGraceSeconds:                    60,
		DefaultDecisionSeconds:                 60,
		RemediationStatusCode:                  http.StatusForbidden,
		HTTPTimeoutSeconds:                     10,
		CaptchaProvider:                        "",
		CaptchaCustomJsURL:                     "",
		CaptchaCustomValidateURL:               "",
		CaptchaCustomKey:                       "",
		CaptchaCustomResponse:                  "",
		CaptchaSiteKey:                         "",
		CaptchaSecretKey:                       "",
		CaptchaGracePeriodSeconds:              1800,
		CaptchaHTMLFilePath:                    "/captcha.html",
		BanHTMLFilePath:                        "",
		TraceHeadersCustomName:                 "",
		RemediationHeadersCustomName:           "",
		ForwardedHeadersCustomName:             "X-Forwarded-For",
		ForwardedHeadersTrustedIPs:             []string{},
		ClientTrustedIPs:                       []string{},
		RedisCacheEnabled:                      false,
		RedisCacheHost:                         "redis:6379",
		RedisCachePassword:                     "",
		RedisCacheDatabase:                     "",
		RedisCacheUnreachableBlock:             true,
	}
}

// GetVariable get variable from file and after in the variables gave by user.
func GetVariable(config *Config, key string) (string, error) {
	value := ""
	object := reflect.Indirect(reflect.ValueOf(config))
	field := object.FieldByName(key + "File")
	// Here linter say you should simplify this code, but lets not, performance is important not clarity and complexity
	fp := field.String()
	if fp != "" {
		file, err := os.Stat(fp)
		if err != nil {
			return value, fmt.Errorf("%s:%s invalid path %w", key, fp, err)
		}
		if file.IsDir() {
			return value, fmt.Errorf("%s:%s path must be a file", key, fp)
		}
		fileValue, err := os.ReadFile(filepath.Clean(fp))
		if err != nil {
			return value, fmt.Errorf("%s:%s read file path failed %w", key, fp, err)
		}
		value = string(fileValue)
		return strings.TrimSpace(value), nil
	}
	field = object.FieldByName(key)
	value = field.String()
	return strings.TrimSpace(value), nil
}

// GetHTMLTemplate get compiled HTML template.
func GetHTMLTemplate(path string) (*template.Template, error) {
	var err error
	if path == "" {
		return nil, errors.New("no html template provided")
	}
	//nolint:gosec
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	html := string(b)
	compiledTemplate, err := template.New("html").Parse(html)
	if err != nil {
		return nil, fmt.Errorf("impossible to compile html template: %w", err)
	}
	return compiledTemplate, nil
}

// ValidateParams validate all the param gave by user.
//
// ValidateParams checks common security settings before mode-specific credentials.
// FR: Le mode CAPI conserve les contrôles captcha, AppSec et journalisation.
// EN: CAPI mode retains captcha, AppSec and logging validation.
// Called by: Gate New and tests; Calls: template, secret and URL validators.
//
//nolint:gocyclo,gocognit
func ValidateParams(config *Config, log *slog.Logger) error {
	if err := validateParamsRequired(config); err != nil {
		return err
	}

	if err := validateCaptcha(config); err != nil {
		return err
	}

	if err := validateParamsIPs(log, config.ForwardedHeadersTrustedIPs, "ForwardedHeadersTrustedIPs"); err != nil {
		return err
	}
	if err := validateParamsIPs(log, config.ClientTrustedIPs, "ClientTrustedIPs"); err != nil {
		return err
	}

	if _, err := GetVariable(config, "RedisCachePassword"); err != nil {
		return err
	}

	if config.CaptchaProvider != "" {
		if _, err := GetVariable(config, "CaptchaSiteKey"); err != nil {
			return err
		}
		if _, err := GetVariable(config, "CaptchaSecretKey"); err != nil {
			return err
		}
		if _, err := GetHTMLTemplate(config.CaptchaHTMLFilePath); err != nil {
			return err
		}
	}
	if config.BanHTMLFilePath != "" {
		if _, err := GetHTMLTemplate(config.BanHTMLFilePath); err != nil {
			return err
		}
	}

	appsecScheme := config.CrowdsecAppsecScheme
	if appsecScheme == "" {
		appsecScheme = config.CrowdsecLapiScheme
	}
	if err := validateURL("CrowdsecAppsec", appsecScheme, config.CrowdsecAppsecHost, config.CrowdsecAppsecPath); err != nil {
		return err
	}
	appsecKey, err := GetVariable(config, "CrowdsecAppsecKey")
	if err != nil {
		return err
	}
	if err = validateParamsAPIKey(strings.TrimSpace(appsecKey), "CrowdsecAppsecKey"); err != nil {
		return err
	}
	if !contains([]string{LogDEBUG, LogINFO, LogWARN, LogERROR}, strings.ToUpper(config.LogLevel)) {
		return fmt.Errorf("LogLevel should be one of (%s,%s,%s,%s)", LogDEBUG, LogINFO, LogWARN, LogERROR)
	}
	if config.LogFilePath != "" {
		file, err := os.OpenFile(filepath.Clean(config.LogFilePath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("LogFilePath is not writable %w", err)
		}
		if err = file.Close(); err != nil {
			return err
		}
	}

	if config.CrowdsecMode == AloneMode {
		if _, err := GetVariable(config, "CrowdsecCapiMachineID"); err != nil {
			return err
		}
		if _, err := GetVariable(config, "CrowdsecCapiPassword"); err != nil {
			return err
		}
		return nil
	}

	if err := validateURL("CrowdsecLapi", config.CrowdsecLapiScheme, config.CrowdsecLapiHost, config.CrowdsecLapiPath); err != nil {
		return err
	}

	lapiKey, err := GetVariable(config, "CrowdsecLapiKey")
	if err != nil {
		return err
	}
	certBouncer, err := GetVariable(config, "CrowdsecLapiTLSCertificateBouncer")
	if err != nil {
		return err
	}
	certBouncerKey, err := GetVariable(config, "CrowdsecLapiTLSCertificateBouncerKey")
	if err != nil {
		return err
	}

	// We need to either have crowdsecLapiKey defined or the BouncerCert and Bouncerkey
	if lapiKey == "" && (certBouncer == "" || certBouncerKey == "") && config.CrowdsecMode != AppsecMode {
		return errors.New("CrowdsecLapiKey || (CrowdsecLapiTLSCertificateBouncer && CrowdsecLapiTLSCertificateBouncerKey): cannot be all empty")
	} else if lapiKey != "" && (certBouncer == "" || certBouncerKey == "") {
		lapiKey = strings.TrimSpace(lapiKey)
		if err = validateParamsAPIKey(lapiKey, "CrowdsecLapiKey"); err != nil {
			return err
		}
	}

	// Case https to contact Crowdsec LAPI and certificate must be provided
	if config.CrowdsecLapiScheme == HTTPS && !config.CrowdsecLapiTLSInsecureVerify {
		if err = validateParamsTLS(config); err != nil {
			return err
		}
	}

	return nil
}

func validateURL(variable, scheme, host, path string) error {
	// This only check that the format of the URL scheme://host/path is correct and do not make requests
	testURL := url.URL{Scheme: scheme, Host: host, Path: path}
	if _, err := http.NewRequest(http.MethodGet, testURL.String(), nil); err != nil {
		return fmt.Errorf("CrowdsecLapiScheme://%sHost: '%v://%v%v' must be a valid URL", variable, scheme, host, path)
	}
	return nil
}

// validHeaderFieldByte reports whether b is a valid byte in a header
// field name. RFC 7230 says:
// valid ! # $ % & ' * + - . ^ _ ` | ~ DIGIT ALPHA
// See https://httpwg.github.io/specs/rfc7230.html#rule.token.separators
func validateParamsAPIKey(key string, paramName string) error {
	reg := regexp.MustCompile("^[a-zA-Z0-9 !#$%&'*+-.^_`|~=/]*$")
	if !reg.MatchString(key) {
		return fmt.Errorf("%s doesn't validate this regexp: '/%s/'", paramName, reg.String())
	}
	return nil
}

func validateParamsTLS(config *Config) error {
	certAuth, err := GetVariable(config, "CrowdsecLapiTLSCertificateAuthority")
	if err != nil {
		return err
	}
	if certAuth == "" {
		return errors.New("CrowdsecLapiTLSCertificateAuthority must be specified when CrowdsecLapiScheme='https' and CrowdsecLapiTLSInsecureVerify=false")
	}
	tlsConfig := new(tls.Config)
	tlsConfig.RootCAs = x509.NewCertPool()
	if !tlsConfig.RootCAs.AppendCertsFromPEM([]byte(certAuth)) {
		return errors.New("failed parsing pem file")
	}
	return nil
}

func validateParamsIPs(log *slog.Logger, listIP []string, key string) error {
	if len(listIP) > 0 {
		if _, err := ip.NewChecker(log, listIP); err != nil {
			return fmt.Errorf("%s must be a list of IP/CIDR :%w", key, err)
		}
	}
	return nil
}

func validateCaptcha(config *Config) error {
	if !contains([]string{"", HcaptchaProvider, RecaptchaProvider, TurnstileProvider, CustomProvider}, config.CaptchaProvider) {
		return fmt.Errorf("CaptchaProvider: must be one of '%s', '%s', '%s' or '%s'", HcaptchaProvider, RecaptchaProvider, TurnstileProvider, CustomProvider)
	}
	if config.CaptchaProvider == CustomProvider {
		if config.CaptchaCustomKey == "" || config.CaptchaCustomResponse == "" || config.CaptchaCustomValidateURL == "" || config.CaptchaCustomJsURL == "" {
			return fmt.Errorf(
				"CaptchaProvider: provider is custom, captchaCustom variables must be filled: CaptchaCustomKey:%s, CaptchaCustomResponse:%s, CaptchaCustomValidateURL:%s, CaptchaCustomJsURL:%s",
				config.CaptchaCustomKey,
				config.CaptchaCustomResponse,
				config.CaptchaCustomValidateURL,
				config.CaptchaCustomJsURL,
			)
		}
	}
	return nil
}

func validateParamsRequired(config *Config) error {
	requiredStrings := map[string]string{
		"CrowdsecLapiScheme": config.CrowdsecLapiScheme,
		"CrowdsecLapiHost":   config.CrowdsecLapiHost,
		"CrowdsecMode":       config.CrowdsecMode,
	}
	for key, val := range requiredStrings {
		if len(val) == 0 {
			return errors.New(key + ": cannot be empty")
		}
	}
	requiredInt0 := map[string]int64{
		"CrowdsecAppsecBodyLimit":      config.CrowdsecAppsecBodyLimit,
		"MetricsUpdateIntervalSeconds": config.MetricsUpdateIntervalSeconds,
	}
	for key, val := range requiredInt0 {
		if val < 0 {
			return errors.New(key + ": cannot be less than 0")
		}
	}
	requiredInt1 := map[string]int64{
		"UpdateIntervalSeconds":     config.UpdateIntervalSeconds,
		"DefaultDecisionSeconds":    config.DefaultDecisionSeconds,
		"HTTPTimeoutSeconds":        config.HTTPTimeoutSeconds,
		"CaptchaGracePeriodSeconds": config.CaptchaGracePeriodSeconds,
	}
	for key, val := range requiredInt1 {
		if val < 1 {
			return errors.New(key + ": cannot be less than 1")
		}
	}
	if len(config.CrowdsecAppsecBodyExceptions) > 32 {
		return errors.New("too many AppSec body exceptions")
	}
	for _, rule := range config.CrowdsecAppsecBodyExceptions {
		if rule.Host == "" || strings.ContainsAny(rule.Host, "/:* \x09\x0d\x0a\x5c") || len(rule.PathRegexp) > 2048 || !strings.HasPrefix(rule.PathRegexp, "^") || len(rule.Methods) == 0 {
			return errors.New("invalid AppSec route exception")
		}
		if _, err := regexp.Compile(rule.PathRegexp); err != nil {
			return errors.New("invalid AppSec route expression")
		}
		for _, method := range rule.Methods {
			if method != "POST" && method != "PUT" && method != "PATCH" {
				return errors.New("AppSec upload exceptions require POST, PUT or PATCH")
			}
		}
	}
	if config.CrowdsecAppsecReadTimeoutSeconds < 0 || config.CrowdsecAppsecReadTimeoutSeconds > 86400 {
		return errors.New("AppSec read timeout must be between 0 and 86400 seconds")
	}
	if config.CrowdsecAppsecMaxConcurrentPerClient < 0 || config.CrowdsecAppsecMaxConcurrentPerClient > 64 {
		return errors.New("AppSec client concurrency must be between 0 and 64")
	}
	if config.StreamDecisionCapacity < 0 || config.StreamDecisionCapacity > 1000000 {
		return errors.New("streamDecisionCapacity must be between 0 (default) and 1000000")
	}
	if config.FailureGraceSeconds < 0 || config.FailureGraceSeconds > 3600 {
		return errors.New("failureGraceSeconds must be between 0 and 3600")
	}
	if config.UpdateMaxFailure < -1 {
		return errors.New("UpdateMaxFailure: cannot be less than -1")
	}
	if config.CrowdsecAppsecBodyLimitAction != "" && config.CrowdsecAppsecBodyLimitAction != "reject" && config.CrowdsecAppsecBodyLimitAction != "partial" {
		return errors.New("crowdsecAppsecBodyLimitAction must be reject or partial")
	}
	if config.CrowdsecAppsecBodyLimit > 16<<20 {
		return errors.New("AppSec body limit cannot exceed 16 MiB")
	}
	if config.CrowdsecAppsecBodyLimit < 0 {
		return errors.New("CrowdsecAppsecBodyLimit: cannot be less than 0")
	}
	if config.CrowdsecAppsecTimeoutSeconds < 0 {
		return errors.New("CrowdsecAppsecTimeoutSeconds: cannot be less than 0")
	}
	if config.RemediationStatusCode < 100 || config.RemediationStatusCode >= 600 {
		return errors.New("RemediationStatusCode: cannot be less than 100 and more than 600")
	}

	if !contains([]string{NoneMode, LiveMode, StreamMode, AloneMode, AppsecMode}, config.CrowdsecMode) {
		return errors.New("CrowdsecMode: must be one of 'none', 'live', 'stream', 'alone' or 'appsec'")
	}
	if !contains([]string{HTTP, HTTPS}, config.CrowdsecLapiScheme) {
		return errors.New("CrowdsecLapiScheme: must be one of 'http' or 'https'")
	}
	if !contains([]string{HTTP, HTTPS, ""}, config.CrowdsecAppsecScheme) {
		return errors.New("CrowdsecAppsecScheme: must be one of 'http' or 'https'")
	}
	return nil
}

func getTLSConfig(config *Config, log *slog.Logger, prefix, scheme string, insecureVerify bool) (*tls.Config, error) {
	tlsConfig := new(tls.Config)
	tlsConfig.RootCAs = x509.NewCertPool()
	if scheme != HTTPS {
		log.Debug("getTLSConfig:" + prefix + "Scheme https:no")
		return tlsConfig, nil
	}
	//nolint:nestif
	if insecureVerify {
		tlsConfig.InsecureSkipVerify = true
		log.Debug("getTLSConfig:" + prefix + "TLSInsecureVerify tlsInsecure:true")
		// If we return here and still want to use client auth this won't work
		// return tlsConfig, nil
	} else {
		certAuthority, err := GetVariable(config, prefix+"TLSCertificateAuthority")
		if err != nil {
			return nil, err
		}
		if len(certAuthority) > 0 {
			if !tlsConfig.RootCAs.AppendCertsFromPEM([]byte(certAuthority)) {
				// here we return because if CrowdsecLapiTLSInsecureVerify is false
				// and CA not load, we can't communicate with https
				return nil, errors.New("getTLSConfig:" + prefix + " cannot load CA and verify cert is enabled")
			}
			log.Debug("getTLSConfig:" + prefix + "TLSCertificateAuthority CA added successfully")
		}
	}
	certBouncer, err := GetVariable(config, prefix+"TLSCertificateBouncer")
	if err != nil {
		return nil, err
	}
	certBouncerKey, err := GetVariable(config, prefix+"TLSCertificateBouncerKey")
	if err != nil {
		return nil, err
	}
	if certBouncer == "" || certBouncerKey == "" {
		return tlsConfig, nil
	}
	clientCert, err := tls.X509KeyPair([]byte(certBouncer), []byte(certBouncerKey))
	if err != nil {
		return nil, fmt.Errorf("getTLSClientConfigCrowdsec impossible to generate ClientCert %w", err)
	}
	tlsConfig.Certificates = append(tlsConfig.Certificates, clientCert)

	return tlsConfig, nil
}

// GetTLSConfigCrowdsec get TLS config from Config.
func GetTLSConfigCrowdsec(config *Config, log *slog.Logger, isAppsec bool) (*tls.Config, error) {
	var prefix string
	if isAppsec && config.CrowdsecAppsecScheme != "" {
		prefix = "CrowdsecAppsec"
		return getTLSConfig(config, log, prefix, config.CrowdsecAppsecScheme, config.CrowdsecAppsecTLSInsecureVerify)
	}
	prefix = "CrowdsecLapi"
	return getTLSConfig(config, log, prefix, config.CrowdsecLapiScheme, config.CrowdsecLapiTLSInsecureVerify)
}
