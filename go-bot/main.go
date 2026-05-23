// main.go — Entry point for SSKAMO Multi-Account Bot (Go)
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	// ─── CLI Flags ──────────────────────────────────────────
	configFile := flag.String("config", "config.json", "Path to config.json")
	accountsFile := flag.String("accounts", "accounts.json", "Path to accounts.json")
	headless := flag.Bool("headless", false, "Run browsers in headless mode")
	concurrent := flag.Int("concurrent", 0, "Max accounts running at once (0 = use config)")
	limit := flag.Int("limit", 0, "Only use first N accounts (0 = all)")
	flag.Parse()

	// ─── Load Config ────────────────────────────────────────
	cfg, err := LoadConfig(*configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Config error: %v%s\n", colorRed, err, colorReset)
		os.Exit(1)
	}

	// ─── Load Accounts ──────────────────────────────────────
	accounts, err := LoadAccounts(*accountsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Accounts error: %v%s\n", colorRed, err, colorReset)
		os.Exit(1)
	}

	// ─── Apply CLI Overrides ────────────────────────────────
	if *headless {
		cfg.Headless = true
	}
	if *concurrent > 0 {
		cfg.MaxConcurrent = *concurrent
	}
	if *limit > 0 && *limit < len(accounts) {
		accounts = accounts[:*limit]
		fmt.Printf("%s[*] Limited to first %d accounts%s\n", colorYellow, len(accounts), colorReset)
	}

	// ─── Resolve logs directory ─────────────────────────────
	logsDir := "logs"
	os.MkdirAll(logsDir, 0755)

	// ─── Graceful Shutdown ──────────────────────────────────
	// Handle Ctrl+C / SIGINT / SIGTERM
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	orchestrator := NewOrchestrator(cfg, accounts, logsDir)

	go func() {
		<-sigChan
		fmt.Printf("\n%s[!] Stopping all sessions...%s\n", colorYellow, colorReset)
		orchestrator.Stop()
	}()

	// ─── Run ────────────────────────────────────────────────
	orchestrator.Run()
}
