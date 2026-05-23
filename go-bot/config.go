// config.go — Config & Account structs + JSON loading
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ─── Config (maps to config.json) ────────────────────────────

// Config holds all global settings for the bot.
type Config struct {
	ProductURL        string   `json:"product_url"`
	TargetSizes       []string `json:"target_sizes"`
	SizePriority      string   `json:"size_priority"`
	CheckIntervalSec  int      `json:"check_interval_seconds"`
	DropTime          string   `json:"drop_time"` // RFC3339 e.g. "2026-05-22T15:00:00+07:00", "" = monitor immediately
	AutoAddToCart     bool     `json:"auto_add_to_cart"`
	AutoCheckout      bool     `json:"auto_checkout"`
	CloseAfterPurchase bool   `json:"close_after_purchase"`
	SharedSizeMode    bool     `json:"shared_size_mode"`
	CookiesFile       string   `json:"cookies_file"`
	CookiesDir        string   `json:"cookies_dir"`
	BlockResources    bool     `json:"block_resources"`
	MaxConcurrent     int      `json:"max_concurrent"`
	Headless          bool     `json:"headless"`
	NotificationSound bool    `json:"notification_sound"`
	MaxRetries        int      `json:"max_retries"`
	TimeoutMs         int      `json:"timeout_ms"`
	UserAgent         string   `json:"user_agent"`
}

// Validate ensures the config has required fields and sane defaults.
func (c *Config) Validate() error {
	if c.ProductURL == "" {
		return fmt.Errorf("product_url is required in config.json")
	}
	if len(c.TargetSizes) == 0 {
		return fmt.Errorf("target_sizes is required in config.json")
	}
	// Apply defaults
	if c.CheckIntervalSec <= 0 {
		c.CheckIntervalSec = 5
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 3
	}
	if c.TimeoutMs <= 0 {
		c.TimeoutMs = 15000
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 3
	}
	if c.SizePriority == "" {
		c.SizePriority = "largest_first"
	}
	if c.CookiesDir == "" {
		c.CookiesDir = "cookies"
	}
	return nil
}

// SortedTargetSizes returns target sizes sorted per the configured priority.
// Supports numeric (26.0) and cloth (S/M/L/XL) sizes.
func (c *Config) SortedTargetSizes(perAccountPriority string) []string {
	priority := perAccountPriority
	if priority == "" {
		priority = c.SizePriority
	}
	if priority == "as_listed" {
		return c.TargetSizes
	}

	// Copy to avoid mutating original
	out := make([]string, len(c.TargetSizes))
	copy(out, c.TargetSizes)

	clothOrder := map[string]float64{
		"XS": 0, "S": 1, "M": 2, "L": 3, "XL": 4,
		"2XL": 5, "XXL": 5, "3XL": 6, "XXXL": 6,
		"インポートS": 1, "インポートM": 2, "インポートL": 3,
		"インポートXL": 4, "インポート2XL": 5, "インポート3XL": 6,
	}

	sizeKey := func(s string) float64 {
		// Try parsing as float first
		var f float64
		if _, err := fmt.Sscanf(s, "%f", &f); err == nil {
			return f
		}
		if v, ok := clothOrder[s]; ok {
			return v
		}
		return 99 // unknown → push to end
	}

	reverse := priority == "largest_first"
	sort.Slice(out, func(i, j int) bool {
		if reverse {
			return sizeKey(out[i]) > sizeKey(out[j])
		}
		return sizeKey(out[i]) < sizeKey(out[j])
	})
	return out
}

// ─── Account (maps to accounts.json entries) ─────────────────

// Account represents a single login credential + optional per-account overrides.
type Account struct {
	Label        string   `json:"label"`
	Email        string   `json:"email"`
	Password     string   `json:"password"`
	SizePriority string   `json:"size_priority,omitempty"` // optional override
}

// Validate ensures the account has required fields.
func (a *Account) Validate() error {
	if a.Email == "" {
		return fmt.Errorf("account missing 'email'")
	}
	if a.Password == "" {
		return fmt.Errorf("account missing 'password'")
	}
	return nil
}

// SafeLabel returns a filesystem-safe label for log filenames.
func (a *Account) SafeLabel() string {
	if a.Label != "" {
		return sanitizeFilename(a.Label)
	}
	return sanitizeFilename(a.Email)
}

func sanitizeFilename(s string) string {
	replacer := strings.NewReplacer(
		" ", "_", "/", "-", "\\", "-", ":", "-",
		"*", "_", "?", "_", "\"", "_", "<", "_",
		">", "_", "|", "_",
	)
	out := replacer.Replace(s)
	out = strings.Trim(out, "._")
	if out == "" {
		return "account"
	}
	return out
}

// ─── Loaders ─────────────────────────────────────────────────

// LoadConfig reads and validates config.json.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read config file %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadAccounts reads and validates accounts.json.
func LoadAccounts(path string) ([]Account, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read accounts file %s: %w", path, err)
	}
	var accounts []Account
	if err := json.Unmarshal(data, &accounts); err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("accounts.json must contain at least one account")
	}
	for i, acc := range accounts {
		if err := acc.Validate(); err != nil {
			return nil, fmt.Errorf("account #%d: %w", i+1, err)
		}
	}
	return accounts, nil
}
