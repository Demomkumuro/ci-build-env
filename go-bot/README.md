# SSKAMO Multi-Account Bot (Go)

High-performance checkout bot rebuilt in Go with Goroutine-based concurrency and `playwright-go`.

## Architecture

```
go-bot/
├── main.go          — Entry point, CLI flags, signal handling
├── config.go        — Config/Account structs, JSON loading, size sorting
├── logger.go        — Colored ANSI console logger + per-account file logger
├── session.go       — AccountSession: browser setup, login, size monitoring, cart + checkout
├── orchestrator.go  — Multi-account orchestrator (Goroutines + buffered channel semaphore)
└── go.mod           — Go module definition
```

### Python → Go Mapping

| Python (`multi_bot.py`) | Go (`go-bot/`) |
|---|---|
| `threading.Thread` | `go func()` goroutine |
| `threading.Semaphore` | Buffered `chan struct{}` |
| `threading.Lock` | `sync.Mutex` |
| `shared_state["purchased_sizes"]` (set) | `SharedState.PurchasedSizes` (map[string]bool) |
| `AccountSession` class | `AccountSession` struct + methods |
| `MultiBotOrchestrator` class | `Orchestrator` struct |
| `colorama` (Fore/Back/Style) | ANSI escape codes (`\033[...m`) |
| `argparse` | `flag` package |

## Setup

### 1. Install Go (1.22+)

Download from https://go.dev/dl/ and verify:

```bash
go version
```

### 2. Initialize Module & Install Dependencies

```bash
cd go-bot
go mod tidy
```

### 3. Install Playwright Browsers

```bash
go run github.com/playwright-community/playwright-go/cmd/playwright install --with-deps chromium
```

> On Windows, `--with-deps` may not be needed. Just `playwright install chromium` works.

### 4. Configure

Edit `config.json` and `accounts.json` (same format as the Python version):

**config.json:**
```json
{
    "product_url": "https://www.sskamo.co.jp/s/g/gKH9351/",
    "target_sizes": ["25.0", "25.5", "26.0", "26.5", "27.0", "27.5"],
    "size_priority": "largest_first",
    "check_interval_seconds": 5,
    "auto_add_to_cart": true,
    "auto_checkout": true,
    "close_after_purchase": true,
    "shared_size_mode": true,
    "max_concurrent": 3,
    "headless": false,
    "notification_sound": true,
    "max_retries": 3,
    "timeout_ms": 16000,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
}
```

**accounts.json:**
```json
[
    {"label": "TK1", "email": "user1@example.com", "password": "pass1"},
    {"label": "TK2", "email": "user2@example.com", "password": "pass2"},
    {"label": "TK3", "email": "user3@example.com", "password": "pass3"}
]
```

### 5. Build & Run

```bash
# Run directly
go run .

# Or build a binary
go build -o sskamo-bot.exe .
.\sskamo-bot.exe

# With flags
go run . --headless --concurrent 2 --limit 3
go run . --config myconfig.json --accounts vip.json
```

## CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--config` | `config.json` | Path to config file |
| `--accounts` | `accounts.json` | Path to accounts file |
| `--headless` | `false` | Run browsers without UI |
| `--concurrent` | `0` (use config) | Max simultaneous browsers |
| `--limit` | `0` (all) | Only use first N accounts |

## How It Works

1. **Orchestrator** loads config + accounts, creates a buffered channel semaphore
2. Each account spawns a **goroutine** that:
   - Waits for a semaphore slot (limits concurrent browsers)
   - Launches a Chromium browser with stealth scripts (navigator.webdriver=false)
   - Logs into sskamo.co.jp (input[name=uid], input[name=pwd])
   - Monitors the product page in a loop (reload + size check every N seconds)
   - **Atomically claims** a size (via `sync.Mutex`) to prevent two accounts buying the same size
   - Executes the 4-step checkout: Login → Add to Cart → Payment → Confirm Order
3. `Ctrl+C` gracefully stops all sessions via `signal.Notify`
4. Final summary shows per-account results + purchased sizes + log file paths

## Key Design Decisions

- **Buffered channel as semaphore**: Replaces Python's `threading.Semaphore`. A channel of size `maxConcurrent` naturally blocks excess goroutines until a slot is released.
- **sync.Mutex + map[string]bool**: Replaces Python's `threading.Lock` + `set()` for atomic size claiming across goroutines.
- **No external logger**: Uses Go's standard `log` package + ANSI codes. Zero dependencies beyond `playwright-go`.
- **NoWaitAfter on confirm click**: The order confirmation click fires without waiting for navigation, matching the Python version's behavior for slow network tolerance.
- **Graceful shutdown**: `os/signal` catches SIGINT/SIGTERM and sets a shared stop flag that all goroutines check.

## Checkout Flow (4-Step)

1. **Login** → Navigate to login.aspx, fill email/password, verify redirect
2. **Add to Cart** → Click size element, click add-to-cart button, handle purchase agreement (goodsagree.aspx)
3. **Payment** → Click cart order button, navigate to payment method page
4. **Confirm** → Click 注文を確定する, wait for order completion page, take screenshot

## Troubleshooting

- **"playwright: executable doesn't exist"** → Run `go run github.com/playwright-community/playwright-go/cmd/playwright install chromium`
- **WAF blocks** → The bot auto-detects WAF blocks and retries. Increase `timeout_ms` if needed.
- **Login failures** → Check email/password in accounts.json. The bot dumps all input fields for debugging.
