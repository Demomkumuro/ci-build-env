// logger.go — Colored console logger + per-account file logger
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ─── ANSI Color Codes ────────────────────────────────────────

const (
	colorReset   = "\033[0m"
	colorRed     = "\033[31m"
	colorGreen   = "\033[32m"
	colorYellow  = "\033[33m"
	colorCyan    = "\033[36m"
	colorMagenta = "\033[35m"
	colorWhite   = "\033[37m"
	colorGray    = "\033[90m" // bright black / light gray
	colorBold    = "\033[1m"
	bgGreen      = "\033[42m"
)

// ─── Global console mutex (prevents interleaved output) ──────

var consoleMu sync.Mutex

// ─── CLog — Console + File Logger ────────────────────────────

// CLog provides structured, colored console output and writes the same
// messages to a per-account log file. Thread-safe.
type CLog struct {
	label      string
	fileLogger *log.Logger
	mu         sync.Mutex
}

// NewCLog creates a CLog for the given account label.
// It initializes a file logger writing to logs/YYYY-MM-DD_<label>.log.
func NewCLog(label string, logsDir string) *CLog {
	// Ensure logs directory exists
	os.MkdirAll(logsDir, 0755)

	safeLabel := sanitizeFilename(label)
	dateStr := time.Now().Format("2006-01-02")
	logPath := filepath.Join(logsDir, fmt.Sprintf("%s_%s.log", dateStr, safeLabel))

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: cannot open log file %s: %v\n", logPath, err)
		return &CLog{
			label:      label,
			fileLogger: log.New(os.Stderr, "", log.LstdFlags),
		}
	}

	return &CLog{
		label:      label,
		fileLogger: log.New(f, "", log.LstdFlags),
	}
}

// ts returns a short timestamp HH:MM:SS
func (c *CLog) ts() string {
	return time.Now().Format("15:04:05")
}

// ─── Console output methods ──────────────────────────────────

// printConsole writes a colored line to stdout (thread-safe).
func (c *CLog) printConsole(color, icon, msg string) {
	consoleMu.Lock()
	defer consoleMu.Unlock()
	fmt.Printf("%s[%s]%s %s[%s]%s %s%s%s %s\n",
		colorGray, c.ts(), colorReset,
		color, c.label, colorReset,
		color, icon, colorReset,
		msg,
	)
}

// Info logs a general informational message.
func (c *CLog) Info(msg string) {
	c.printConsole(colorCyan, "ℹ", msg)
	c.fileLogger.Printf("[INFO] [%s] %s", c.label, msg)
}

// Success logs a success message.
func (c *CLog) Success(msg string) {
	c.printConsole(colorGreen, "✓", msg)
	c.fileLogger.Printf("[INFO] [%s] %s", c.label, msg)
}

// Warning logs a warning message.
func (c *CLog) Warning(msg string) {
	c.printConsole(colorYellow, "⚠", msg)
	c.fileLogger.Printf("[WARN] [%s] %s", c.label, msg)
}

// Error logs an error message.
func (c *CLog) Error(msg string) {
	c.printConsole(colorRed, "✗", msg)
	c.fileLogger.Printf("[ERROR] [%s] %s", c.label, msg)
}

// Cart logs a cart/checkout action.
func (c *CLog) Cart(msg string) {
	c.printConsole(colorGreen, "🛒", msg)
	c.fileLogger.Printf("[INFO] [%s] %s", c.label, msg)
}

// Monitor logs a monitoring loop message.
func (c *CLog) Monitor(msg string) {
	c.printConsole(colorMagenta, "👁", msg)
	c.fileLogger.Printf("[INFO] [%s] %s", c.label, msg)
}

// Raw prints a plain line to console (no timestamp/prefix) + file.
func (c *CLog) Raw(msg string) {
	consoleMu.Lock()
	defer consoleMu.Unlock()
	fmt.Println(msg)
	c.fileLogger.Printf("[INFO] [%s] %s", c.label, msg)
}

// ─── Banner / Summary helpers ────────────────────────────────

// PrintBanner prints the startup banner.
func PrintBanner(accounts []Account, cfg *Config) {
	n := len(accounts)
	mc := cfg.MaxConcurrent
	queued := n - mc
	if queued < 0 {
		queued = 0
	}
	url := cfg.ProductURL
	if len(url) > 50 {
		url = url[:50] + "..."
	}
	tgt := strings.Join(cfg.TargetSizes, ", ")
	if len(tgt) > 47 {
		tgt = tgt[:47] + "..."
	}

	fmt.Printf(`
%s╔══════════════════════════════════════════════════════════════╗
║  %s⚽ SSKAMO Multi-Account Bot (Go)%s                                ║
╠══════════════════════════════════════════════════════════════╣
║  %sTotal accounts:  %s%-5d%s                                     ║
║  %sRunning at once: %s%-5d%s  (max_concurrent)                    ║
║  %sIn queue:        %s%-5d%s  (waiting for slot)                 ║
║  %sProduct:    %s%s
║  %sTarget:     %s%-47s%s ║
║  %sLogs:       %s./logs/%s                                         ║
╚══════════════════════════════════════════════════════════════╝%s
`,
		colorCyan,
		colorWhite, colorCyan,
		colorYellow, colorWhite, n, colorCyan,
		colorYellow, colorGreen, mc, colorCyan,
		colorYellow, colorWhite, queued, colorCyan,
		colorYellow, colorWhite, url,
		colorYellow, colorGreen, tgt, colorCyan,
		colorYellow, colorWhite, colorCyan,
		colorReset,
	)

	// Account list
	for i, acc := range accounts {
		slot := fmt.Sprintf("%s[ACTIVE]%s", colorGreen, colorReset)
		if i >= mc {
			slot = fmt.Sprintf("%s[QUEUE ]%s", colorYellow, colorReset)
		}
		lbl := acc.Label
		if lbl == "" {
			lbl = acc.Email
		}
		fmt.Printf("  %s [%d] %s%-20s%s %s%s%s\n",
			slot, i+1, colorWhite, lbl, colorReset,
			colorGray, acc.Email, colorReset,
		)
	}
	fmt.Println()
}

// PrintSummary prints the final run summary.
func PrintSummary(sessions []*AccountSession, purchased map[string]bool, logsDir string) {
	consoleMu.Lock()
	defer consoleMu.Unlock()

	fmt.Printf("\n%s%s\n", colorCyan, strings.Repeat("═", 58))
	fmt.Println("  Final Summary")
	fmt.Printf("%s%s\n", strings.Repeat("═", 58), colorReset)

	for _, s := range sessions {
		status := fmt.Sprintf("%sNot purchased", colorRed)
		if s.Carted() {
			status = fmt.Sprintf("%sPurchased ✓", colorGreen)
		}
		fmt.Printf("  %s%-22s%s %s%s  %s(checks: %d)%s\n",
			colorWhite, s.Label(), colorReset,
			status, colorReset,
			colorGray, s.CheckCount(), colorReset,
		)
	}

	// Purchased sizes
	sizeList := "None"
	if len(purchased) > 0 {
		var sizes []string
		for s := range purchased {
			sizes = append(sizes, s)
		}
		sizeList = strings.Join(sizes, ", ")
	}
	fmt.Printf("\n  %sSizes purchased: %s%s%s\n", colorYellow, colorGreen, sizeList, colorReset)
	fmt.Printf("  %sLogs saved in:   %s%s%s\n\n", colorYellow, colorWhite, logsDir, colorReset)
}
