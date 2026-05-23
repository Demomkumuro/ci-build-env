// session.go — AccountSession: one browser context = one account
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/playwright-community/playwright-go"
)

// ─── CSS Selectors (mirrored from multi_bot.py) ──────────────

const (
	SEL_SIZE_PARENT  = "dl.block-variation--item.block-size--item"
	SEL_SIZE_ITEMS   = "dt.block-variation--item-term.block-size--item-term"
	SEL_SIZE_LABEL   = "span"
	SEL_SIZE_STOCK   = "div.block-size--item-term-stock"
	SEL_SIZE_SOLDOUT = "div.block-size--item-term-stock-soldout"
	SEL_SIZE_INPUT   = "input.goods_size"
	SEL_ADD_CART_BTN = "button.block-add-cart--btn"
	SEL_CART_BTN     = "input.block-cart--order-btn"
	SEL_PRODUCT_NAME = "h1.optimaized-h1"
	SEL_SALE_PRICE   = ".block-goods-sale--sale.price"
	SEL_PRICE        = ".block-goods-price"

	LOGIN_URL      = "https://www.sskamo.co.jp/s/customer/login.aspx"
	LOGIN_EMAIL_SEL = "input[name=uid]"
	LOGIN_PASS_SEL  = "input[name=pwd]"
	LOGIN_BTN_SEL   = "input[value*=ログインする]"

	// Stealth script: removes navigator.webdriver flag
	STEALTH_SCRIPT = `Object.defineProperty(navigator, "webdriver", {get: function(){return false}});`
)

// ─── SharedState ─────────────────────────────────────────────

// SharedState holds data shared across all goroutines (accounts).
// All access must go through the embedded Mutex.
type SharedState struct {
	mu              sync.Mutex
	PurchasedSizes  map[string]bool
	Stop            bool
}

// NewSharedState creates a new SharedState.
func NewSharedState() *SharedState {
	return &SharedState{
		PurchasedSizes: make(map[string]bool),
	}
}

// ClaimSize atomically checks if a size is available and claims it.
// Returns true if the caller now owns the claim.
// In sharedSizeMode, all accounts can buy the same size (no blocking).
func (s *SharedState) ClaimSize(size string, sharedSizeMode bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Stop {
		return false
	}
	if sharedSizeMode {
		// All accounts can buy the same size
		return true
	}
	if s.PurchasedSizes[size] {
		// Already claimed by another account
		return false
	}
	// Claim it immediately
	s.PurchasedSizes[size] = true
	return true
}

// ReleaseSize removes a claim (used when add-to-cart fails).
func (s *SharedState) ReleaseSize(size string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.PurchasedSizes, size)
}

// ShouldStop returns true if the global stop flag is set.
func (s *SharedState) ShouldStop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Stop
}

// SetStop sets the global stop flag.
func (s *SharedState) SetStop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Stop = true
}

// ─── SizeInfo ────────────────────────────────────────────────

// SizeInfo holds information about a single size option on the page.
type SizeInfo struct {
	Label   string
	InStock bool
	Element playwright.ElementHandle
	SKU     string
}

// ─── AccountSession ──────────────────────────────────────────

// AccountSession manages one browser context for one account.
// It runs in its own goroutine.
type AccountSession struct {
	account  Account
	config   *Config
	shared   *SharedState
	log      *CLog

	// Target sizes sorted by priority
	targetSizes []string

	// Cookie persistence
	cookiePath string

	// State
	carted     bool
	loggedIn   bool
	checkCount int
	retryCount int
	startTime  time.Time

	// Standby
	dropSignal <-chan struct{} // closed by orchestrator at drop time; nil = run immediately

	// Playwright objects
	pw      *playwright.Playwright
	browser playwright.Browser
	context playwright.BrowserContext
	page    playwright.Page
}

// NewAccountSession creates a new session for the given account.
func NewAccountSession(acc Account, cfg *Config, shared *SharedState, logsDir string) *AccountSession {
	log := NewCLog(acc.Label, logsDir)
	targetSizes := cfg.SortedTargetSizes(acc.SizePriority)

	log.Info(fmt.Sprintf("Size priority: %s → order: %v", cfg.SizePriority, targetSizes))
	if cfg.SharedSizeMode {
		log.Info("Shared size mode: ALL accounts will buy the SAME in-stock size")
	}

	return &AccountSession{
		account:     acc,
		config:      cfg,
		shared:      shared,
		log:         log,
		targetSizes: targetSizes,
	}
}

// Label returns the display label for this session.
func (s *AccountSession) Label() string {
	if s.account.Label != "" {
		return s.account.Label
	}
	return s.account.Email
}

// Carted returns whether this session successfully added to cart.
func (s *AccountSession) Carted() bool { return s.carted }

// CheckCount returns the number of monitoring checks performed.
func (s *AccountSession) CheckCount() int { return s.checkCount }

// ── Browser Setup ────────────────────────────────────────────

func (s *AccountSession) setup() error {
	s.log.Info("Setting up browser...")

	// Determine cookie path for this account
	s.cookiePath = filepath.Join(s.config.CookiesDir, s.account.SafeLabel()+".json")

	pw, err := playwright.Run()
	if err != nil {
		return fmt.Errorf("playwright init failed: %w", err)
	}
	s.pw = pw

	// Launch chromium — anti-detection + extreme memory/GPU optimizations
	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(s.config.Headless),
		Args: []string{
			"--disable-blink-features=AutomationControlled",
			"--no-sandbox",
			"--disable-dev-shm-usage",
			"--disable-extensions",
			"--disable-background-networking",
			"--disable-sync",
			"--disable-translate",
			"--disable-features=TranslateUI",
			"--disable-backgrounding-occluded-windows",
			"--disable-renderer-backgrounding",
			"--disable-ipc-flooding-protection",
			"--disable-client-side-phishing-detection",
			"--disable-hang-monitor",
			"--disable-popup-blocking",
			"--disable-prompt-on-repost",
			"--no-first-run",
			"--js-flags=--max-old-space-size=256",
			"--aggressive-cache-discard",
			// ── Nuclear GPU / Rasterizer Kill-switches ──
			"--disable-gpu",
			"--disable-software-rasterizer",
			"--disable-gl-drawing-for-tests",
			"--disable-canvas-aa",
			"--disable-2d-canvas-clip-aa",
			"--disable-accelerated-2d-canvas",
			"--disable-gpu-compositing",
		},
	})
	if err != nil {
		return fmt.Errorf("browser launch failed: %w", err)
	}
	s.browser = browser

	// Create context with Japanese locale and optional custom user agent
	ctxOpts := playwright.BrowserNewContextOptions{
		Viewport: &playwright.Size{Width: 1280, Height: 720},
		Locale:   playwright.String("ja-JP"),
	}
	if s.config.UserAgent != "" {
		ctxOpts.UserAgent = playwright.String(s.config.UserAgent)
	}

	// ── Cookie Persistence: load saved cookies ──
	if _, err := os.Stat(s.cookiePath); err == nil {
		cookieData, err := os.ReadFile(s.cookiePath)
		if err == nil && len(cookieData) > 10 {
			var state playwright.OptionalStorageState
			if err := json.Unmarshal(cookieData, &state); err == nil {
				ctxOpts.StorageState = &state
				s.log.Success(fmt.Sprintf("Loaded cookies from %s", s.cookiePath))
			} else {
				s.log.Warning(fmt.Sprintf("Cookie file corrupt, ignoring: %v", err))
			}
		}
	}

	ctx, err := browser.NewContext(ctxOpts)
	if err != nil {
		return fmt.Errorf("context creation failed: %w", err)
	}
	s.context = ctx

	// Inject stealth script to hide webdriver flag
	if err := ctx.AddInitScript(playwright.Script{
		Content: playwright.String(STEALTH_SCRIPT),
	}); err != nil {
		return fmt.Errorf("stealth script injection failed: %w", err)
	}

	// Create page
	page, err := ctx.NewPage()
	if err != nil {
		return fmt.Errorf("page creation failed: %w", err)
	}
	s.page = page

	// Set default timeout
	page.SetDefaultTimeout(float64(s.config.TimeoutMs))

	// ── Nuclear Resource Blocking ──
	// Blocks heavy asset types AND third-party trackers by URL pattern.
	if s.config.BlockResources {
		blockedTypes := map[string]bool{
			"image":       true,
			"media":       true,
			"font":        true,
			"stylesheet":  true,
			"eventsource": true, // server-sent events = unnecessary overhead
		}
		blockedDomains := []string{
			"google-analytics.com",
			"analytics.google.com",
			"doubleclick.net",
			"googletagmanager.com",
			"googletagservices.com",
			"facebook.net",
			"connect.facebook.net",
			"hotjar.com",
			"clarity.ms",
			"adservice.google",
		}
		if err := page.Route("**/*", func(route playwright.Route) {
			req := route.Request()
			// Block by resource type
			if blockedTypes[req.ResourceType()] {
				route.Abort()
				return
			}
			// Block by tracker domain
			url := req.URL()
			for _, domain := range blockedDomains {
				if strings.Contains(url, domain) {
					route.Abort()
					return
				}
			}
			route.Continue()
		}); err != nil {
			s.log.Warning(fmt.Sprintf("Resource blocking setup failed: %v", err))
		} else {
			s.log.Info("☢️  Nuclear blocking ACTIVE: assets/eventsource/trackers blocked")
		}
	}

	s.log.Success("Browser ready")
	return nil
}

// ── Login ────────────────────────────────────────────────────

func (s *AccountSession) login() bool {
	s.log.Info(fmt.Sprintf("Logging in as %s...", s.account.Email))

	// Navigate to login page
	if _, err := s.page.Goto(LOGIN_URL, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateDomcontentloaded,
		Timeout:   playwright.Float(float64(s.config.TimeoutMs)),
	}); err != nil {
		s.log.Error(fmt.Sprintf("Login page navigation failed: %v", err))
		return false
	}
	s.page.WaitForLoadState(playwright.PageWaitForLoadStateOptions{
		State:   playwright.LoadStateDomcontentloaded,
		Timeout: playwright.Float(float64(s.config.TimeoutMs)),
	})

	// ── If cookies were loaded, verify session is still valid ──
	currentURL := s.page.URL()
	if !strings.Contains(currentURL, "login.aspx") {
		// Redirected away from login → session from cookies is valid
		content, _ := s.page.Content()
		memberKeywords := []string{"ログアウト", "マイページ", "会員"}
		for _, kw := range memberKeywords {
			if strings.Contains(content, kw) {
				s.loggedIn = true
				s.log.Success(fmt.Sprintf("Session restored from cookies → already logged in! (%s)", currentURL))
				return true
			}
		}
		// Redirected but can't confirm member area — still treat as success
		s.loggedIn = true
		s.log.Success(fmt.Sprintf("Cookies valid — redirected to %s (skipping login)", currentURL))
		return true
	}

	// ── Fresh login needed (no cookies or expired) ──
	s.log.Info("No valid session — performing fresh login...")

	// Fill email field (input[name=uid]) — wait for form to render (may load via JS)
	emailEl, err := s.page.WaitForSelector(LOGIN_EMAIL_SEL, playwright.PageWaitForSelectorOptions{
		State:   playwright.WaitForSelectorStateVisible,
		Timeout: playwright.Float(8000),
	})
	if err != nil || emailEl == nil {
		// Retry: re-navigate to login page and try again
		s.log.Warning("Login form not found — retrying navigation...")
		s.page.Goto(LOGIN_URL, playwright.PageGotoOptions{
			WaitUntil: playwright.WaitUntilStateDomcontentloaded,
			Timeout:   playwright.Float(float64(s.config.TimeoutMs)),
		})
		emailEl, err = s.page.WaitForSelector(LOGIN_EMAIL_SEL, playwright.PageWaitForSelectorOptions{
			State:   playwright.WaitForSelectorStateVisible,
			Timeout: playwright.Float(8000),
		})
		if err != nil || emailEl == nil {
			s.log.Error("Login form STILL not found after retry")
			s.dumpInputs()
			return false
		}
	}
	if err := emailEl.Fill(s.account.Email); err != nil {
		s.log.Error(fmt.Sprintf("Email fill failed: %v", err))
		return false
	}

	// Fill password field (input[name=pwd])
	passEl, err := s.page.QuerySelector(LOGIN_PASS_SEL)
	if err != nil || passEl == nil {
		s.log.Error("Password field not found")
		return false
	}
	if err := passEl.Fill(s.account.Password); err != nil {
		s.log.Error(fmt.Sprintf("Password fill failed: %v", err))
		return false
	}
	time.Sleep(100 * time.Millisecond)

	// Click login button (input[value*=ログインする])
	btn, err := s.page.QuerySelector(LOGIN_BTN_SEL)
	if err == nil && btn != nil {
		btn.Click()
	} else {
		// Fallback: press Enter on password field
		passEl.Press("Enter")
	}

	// Wait for navigation
	s.page.WaitForLoadState(playwright.PageWaitForLoadStateOptions{
		State:   playwright.LoadStateDomcontentloaded,
		Timeout: playwright.Float(8000),
	})
	time.Sleep(2 * time.Second)

	// PRIMARY CHECK: URL-based — failed login stays on login.aspx
	currentURL = s.page.URL()
	if strings.Contains(currentURL, "login.aspx") {
		content, _ := s.page.Content()
		errorKeywords := []string{"ログインに失敗", "エラー", "誤り", "不正", "確認して"}
		for _, kw := range errorKeywords {
			if strings.Contains(content, kw) {
				s.log.Error(fmt.Sprintf("Login FAILED (エラー: %s) — check credentials", kw))
				s.log.Error(fmt.Sprintf("Login FAILED | url=%s", currentURL))
				return false
			}
		}
		s.log.Error("Login FAILED — still on login page. Wrong email/password?")
		s.log.Error(fmt.Sprintf("Login FAILED | url=%s", currentURL))
		return false
	}

	// SECONDARY CHECK: confirm member area indicators
	content, _ := s.page.Content()
	memberKeywords := []string{"ログアウト", "マイページ", "会員"}
	for _, kw := range memberKeywords {
		if strings.Contains(content, kw) {
			s.loggedIn = true
			s.log.Success(fmt.Sprintf("Login OK → redirected to %s", currentURL))
			return true
		}
	}

	// Redirected but can't confirm — treat as success
	s.loggedIn = true
	s.log.Warning(fmt.Sprintf("Login redirect OK but member area not confirmed. Proceeding. url=%s", currentURL))
	return true
}

// dumpInputs logs all input elements on the page (for debugging login issues).
func (s *AccountSession) dumpInputs() {
	inputs, err := s.page.QuerySelectorAll("input")
	if err != nil {
		return
	}
	for _, inp := range inputs {
		inputType, _ := inp.GetAttribute("type")
		name, _ := inp.GetAttribute("name")
		id, _ := inp.GetAttribute("id")
		s.log.Info(fmt.Sprintf("  input type=%s name=%s id=%s", inputType, name, id))
	}
}

// ── Page Helpers ─────────────────────────────────────────────

// wafBlocked checks if the page shows a WAF (Web Application Firewall) block.
func (s *AccountSession) wafBlocked() bool {
	content, err := s.page.Content()
	if err != nil {
		return false
	}
	return strings.Contains(content, "使用できない文字") || strings.Contains(content, "シングルクォーテーション")
}

// loadPage navigates to the product page with retries and WAF detection.
func (s *AccountSession) loadPage() bool {
	for attempt := 0; attempt < s.config.MaxRetries; attempt++ {
		_, err := s.page.Goto(s.config.ProductURL, playwright.PageGotoOptions{
			WaitUntil: playwright.WaitUntilStateDomcontentloaded,
			Timeout:   playwright.Float(float64(s.config.TimeoutMs)),
		})
		if err != nil {
			s.log.Warning(fmt.Sprintf("Load page error (attempt %d): %v", attempt+1, err))
			time.Sleep(2 * time.Second)
			continue
		}
		if s.wafBlocked() {
			s.log.Warning(fmt.Sprintf("WAF block (attempt %d)", attempt+1))
			time.Sleep(2 * time.Second)
			continue
		}
		// Wait for size elements to appear
		if _, err := s.page.WaitForSelector(SEL_SIZE_ITEMS, playwright.PageWaitForSelectorOptions{
			Timeout: playwright.Float(float64(s.config.TimeoutMs)),
		}); err != nil {
			s.log.Warning(fmt.Sprintf("Size elements not found (attempt %d): %v", attempt+1, err))
			time.Sleep(2 * time.Second)
			continue
		}
		return true
	}
	return false
}

// reloadPage reloads the current page with WAF detection.
func (s *AccountSession) reloadPage() bool {
	_, err := s.page.Reload(playwright.PageReloadOptions{
		WaitUntil: playwright.WaitUntilStateDomcontentloaded,
		Timeout:   playwright.Float(float64(s.config.TimeoutMs)),
	})
	if err != nil {
		return false
	}
	if s.wafBlocked() {
		return s.loadPage()
	}
	_, err = s.page.WaitForSelector(SEL_SIZE_ITEMS, playwright.PageWaitForSelectorOptions{
		Timeout: playwright.Float(float64(s.config.TimeoutMs)),
	})
	return err == nil
}

// ── Size Checking ────────────────────────────────────────────

// checkSizes returns a map of label → SizeInfo for all size options on the page.
// Deduplicates by label — first in-stock entry wins.
func (s *AccountSession) checkSizes() map[string]*SizeInfo {
	sizes := make(map[string]*SizeInfo)

	dls, err := s.page.QuerySelectorAll(SEL_SIZE_PARENT)
	if err != nil {
		s.log.Error(fmt.Sprintf("check_sizes error: %v", err))
		return sizes
	}

	for _, dl := range dls {
		// Get the <dt> element
		dt, err := dl.QuerySelector(SEL_SIZE_ITEMS)
		if err != nil || dt == nil {
			continue
		}

		// Get label text from <span> inside <dt>
		lblEl, err := dt.QuerySelector(SEL_SIZE_LABEL)
		if err != nil || lblEl == nil {
			continue
		}
		label, _ := lblEl.InnerText()
		label = strings.TrimSpace(label)

		// Check if size is inactive (sold out / unavailable)
		dlClass, _ := dl.GetAttribute("class")
		isInactive := strings.Contains(dlClass, "inactive")

		// Check stock indicator
		stockEl, _ := dt.QuerySelector(SEL_SIZE_STOCK)
		inStock := false
		if !isInactive && stockEl != nil {
			stockText, _ := stockEl.InnerText()
			inStock = strings.Contains(stockText, "在庫あり")
		}

		// Get SKU from hidden input
		sku := ""
		inp, _ := dt.QuerySelector(SEL_SIZE_INPUT)
		if inp != nil {
			sku, _ = inp.GetAttribute("value")
		}

		// Deduplicate: first in-stock entry wins
		if existing, ok := sizes[label]; ok {
			if inStock && !existing.InStock {
				sizes[label] = &SizeInfo{
					Label:   label,
					InStock: true,
					Element: dt,
					SKU:     sku,
				}
			}
		} else {
			sizes[label] = &SizeInfo{
				Label:   label,
				InStock: inStock,
				Element: dt,
				SKU:     sku,
			}
		}
	}

	return sizes
}

// printSizes logs the current stock status of all sizes.
func (s *AccountSession) printSizes(sizes map[string]*SizeInfo) {
	for lbl, info := range sizes {
		status := fmt.Sprintf("%s●%s", colorGreen, colorReset)
		if !info.InStock {
			status = fmt.Sprintf("%s○%s", colorRed, colorReset)
		}
		mark := ""
		for _, t := range s.targetSizes {
			if t == lbl {
				mark = fmt.Sprintf(" %s%sTARGET%s", bgGreen, colorWhite, colorReset)
				break
			}
		}
		s.log.Raw(fmt.Sprintf("    %-6s %s%s", lbl, status, mark))
	}
}

// ── Cart & Checkout ──────────────────────────────────────────

// handlePurchaseAgreement handles the goodsagree.aspx page for limited items.
// Clicks 同意します (I agree) if the agreement page is detected.
func (s *AccountSession) handlePurchaseAgreement() bool {
	url := s.page.URL()
	body, _ := s.page.InnerText("body")

	if !strings.Contains(url, "goodsagree") && !strings.Contains(body, "商品購入規約") {
		return false // not on agreement page
	}

	s.log.Cart("📋 Purchase agreement page detected — clicking 同意します...")

	// Try multiple button selectors
	candidates := []string{
		"button:has-text('同意します')",
		"input[value='同意します']",
		"a:has-text('同意します')",
		"button:has-text('同意')",
		"input[value*='同意']",
	}

	for _, sel := range candidates {
		btn, err := s.page.QuerySelector(sel)
		if err == nil && btn != nil {
			btn.Click(playwright.ElementHandleClickOptions{
				NoWaitAfter: playwright.Bool(true),
			})
			s.log.Cart("Agreed to purchase terms")
			time.Sleep(100 * time.Millisecond)
			return true
		}
	}

	s.log.Error("同意します button NOT FOUND on agreement page")
	return false
}

// addToCart clicks a size element, then clicks the add-to-cart button.
// Also handles the purchase agreement page if it appears.
func (s *AccountSession) addToCart(dtEl playwright.ElementHandle) bool {
	// Click the size element — NoWaitAfter for instant dispatch
	if err := dtEl.Click(playwright.ElementHandleClickOptions{
		NoWaitAfter: playwright.Bool(true),
	}); err != nil {
		s.log.Error(fmt.Sprintf("Size click failed: %v", err))
		return false
	}

	// Wait for add-to-cart button to appear (replaces fixed sleep)
	btn, err := s.page.WaitForSelector(SEL_ADD_CART_BTN, playwright.PageWaitForSelectorOptions{
		State:   playwright.WaitForSelectorStateVisible,
		Timeout: playwright.Float(3000),
	})
	if err != nil || btn == nil {
		s.log.Error("Add-to-cart button not found after size click")
		return false
	}

	if err := btn.Click(playwright.ElementHandleClickOptions{
		NoWaitAfter: playwright.Bool(true),
	}); err != nil {
		s.log.Error(fmt.Sprintf("Add-to-cart click failed: %v", err))
		return false
	}
	s.log.Cart("Added to cart!")

	// Handle purchase agreement popup (limited items)
	time.Sleep(100 * time.Millisecond)
	s.handlePurchaseAgreement()

	return true
}

// proceedCheckout clicks the cart order button (Step 1→2).
func (s *AccountSession) proceedCheckout() bool {
	btn, err := s.page.WaitForSelector(SEL_CART_BTN, playwright.PageWaitForSelectorOptions{
		Timeout: playwright.Float(8000),
	})
	if err != nil || btn == nil {
		s.log.Warning("Cart order button not found")
		return false
	}

	if err := btn.Click(playwright.ElementHandleClickOptions{
		NoWaitAfter: playwright.Bool(true),
	}); err != nil {
		s.log.Error(fmt.Sprintf("Cart order button click failed: %v", err))
		return false
	}
	s.log.Cart("Clicked ご注文手続きへ")

	return s.handlePaymentPage()
}

// handlePaymentPage handles the payment method page (Step 2→3).
// Clicks the "next" button to proceed to confirmation.
func (s *AccountSession) handlePaymentPage() bool {
	body, _ := s.page.InnerText("body")
	if strings.Contains(body, "注文を確定する") || strings.Contains(body, "ご注文の確認") {
		s.log.Cart("Already on confirmation page")
		return true
	}

	candidates := []string{
		"input[value*='注文内容']",
		"input[value*='確認へ']",
		"input[value*='次へ']",
		"input[type='submit']",
	}

	for _, sel := range candidates {
		btn, err := s.page.QuerySelector(sel)
		if err == nil && btn != nil {
			val, _ := btn.GetAttribute("value")
			s.log.Cart(fmt.Sprintf("Step2 clicking: %s", strings.TrimSpace(val)))
			btn.Click(playwright.ElementHandleClickOptions{
				NoWaitAfter: playwright.Bool(true),
			})
			return true
		}
	}

	return true // if no button found, we may already be on the right page
}

// confirmOrder clicks 注文を確定する (Step 3→4).
func (s *AccountSession) confirmOrder() bool {
	s.log.Cart("Looking for 注文を確定する...")

	s.page.WaitForLoadState(playwright.PageWaitForLoadStateOptions{
		State:   playwright.LoadStateDomcontentloaded,
		Timeout: playwright.Float(float64(s.config.TimeoutMs)),
	})
	time.Sleep(200 * time.Millisecond)

	// Try exact selectors first
	candidates := []string{
		"input[value='注文を確定する']",
		"button:has-text('注文を確定する')",
		"input[value*='確定する']",
		"input[value*='注文確定']",
		"input[type='submit'][value*='注文']",
	}

	for _, sel := range candidates {
		btn, err := s.page.QuerySelector(sel)
		if err == nil && btn != nil {
			val, _ := btn.GetAttribute("value")
			if val == "" {
				val, _ = btn.InnerText()
			}
			if val == "" {
				val = "confirm"
			}
			s.log.Cart(fmt.Sprintf("Clicking 「%s」", strings.TrimSpace(val)))
			btn.Click(playwright.ElementHandleClickOptions{
				NoWaitAfter: playwright.Bool(true),
				Timeout:     playwright.Float(5000),
			})
			return s.checkComplete()
		}
	}

	// Fallback: scan all submit buttons for order-related keywords
	buttons, _ := s.page.QuerySelectorAll("input[type='submit'],button[type='submit']")
	for _, b := range buttons {
		val, _ := b.GetAttribute("value")
		if val == "" {
			val, _ = b.InnerText()
		}
		keywords := []string{"確定", "注文", "購入"}
		for _, kw := range keywords {
			if strings.Contains(val, kw) {
				s.log.Cart(fmt.Sprintf("Clicking 「%s」", strings.TrimSpace(val)))
				b.Click(playwright.ElementHandleClickOptions{
					NoWaitAfter: playwright.Bool(true),
					Timeout:     playwright.Float(5000),
				})
				return s.checkComplete()
			}
		}
	}

	s.log.Error("注文を確定する NOT FOUND — please click manually")
	return false
}

// checkComplete waits for the order complete page (60s timeout for slow networks).
func (s *AccountSession) checkComplete() bool {
	longTimeout := float64(s.config.TimeoutMs)
	if longTimeout < 60000 {
		longTimeout = 60000
	}

	s.log.Cart("Waiting for order confirmation page...")

	s.page.WaitForLoadState(playwright.PageWaitForLoadStateOptions{
		State:   playwright.LoadStateDomcontentloaded,
		Timeout: playwright.Float(longTimeout),
	})
	time.Sleep(200 * time.Millisecond)

	body, _ := s.page.InnerText("body")
	completionKeywords := []string{"ご注文完了", "注文完了", "ありがとうございます"}
	for _, kw := range completionKeywords {
		if strings.Contains(body, kw) {
			s.log.Success("ORDER COMPLETE! 注文完了！")
			s.takeScreenshot("order_complete")
			return true
		}
	}

	s.log.Warning(fmt.Sprintf("Order submitted — verify at: %s", s.page.URL()))
	return true
}

// takeScreenshot saves a full-page screenshot to the logs directory.
func (s *AccountSession) takeScreenshot(suffix string) {
	safeLabel := s.account.SafeLabel()
	dateStr := time.Now().Format("20060102_150405")
	// Ensure logs directory exists
	os.MkdirAll("logs", 0755)
	filename := fmt.Sprintf("logs/%s_%s_%s.png", dateStr, safeLabel, suffix)
	_, err := s.page.Screenshot(playwright.PageScreenshotOptions{
		Path:     playwright.String(filename),
		FullPage: playwright.Bool(true),
	})
	if err != nil {
		s.log.Warning(fmt.Sprintf("Screenshot failed: %v", err))
	} else {
		s.log.Success(fmt.Sprintf("Screenshot saved: %s", filename))
	}
}

// ── Product Info ─────────────────────────────────────────────

func (s *AccountSession) logProductInfo() {
	nameEl, _ := s.page.QuerySelector(SEL_PRODUCT_NAME)
	productName := "Unknown"
	if nameEl != nil {
		productName, _ = nameEl.InnerText()
		productName = strings.TrimSpace(productName)
	}
	priceEl, _ := s.page.QuerySelector(SEL_SALE_PRICE)
	if priceEl == nil {
		priceEl, _ = s.page.QuerySelector(SEL_PRICE)
	}
	price := "Unknown"
	if priceEl != nil {
		price, _ = priceEl.InnerText()
		price = strings.TrimSpace(price)
	}
	s.log.Info(fmt.Sprintf("Product: %s | Price: %s", productName, price))
}

// ── Purchase Logic ───────────────────────────────────────────

// tryPurchase attempts to buy a target size from the available sizes.
// Returns true if purchase was initiated (carted or overflow carted).
func (s *AccountSession) tryPurchase(sizes map[string]*SizeInfo) bool {
	for _, target := range s.targetSizes {
		info, ok := sizes[target]
		if !ok || !info.InStock {
			continue
		}

		if !s.shared.ClaimSize(target, s.config.SharedSizeMode) {
			s.log.Info(fmt.Sprintf("Size %s already claimed by another account", target))
			continue
		}

		s.log.Success(fmt.Sprintf("SIZE %s IN STOCK — claimed by %s!", target, s.Label()))

		if s.config.NotificationSound {
			go playAlert()
		}

		if s.config.AutoAddToCart {
			if s.addToCart(info.Element) {
				s.carted = true
				if s.config.AutoCheckout {
					if s.proceedCheckout() {
						s.confirmOrder()
					}
				}
				return true
			}
			s.shared.ReleaseSize(target)
			s.log.Warning(fmt.Sprintf("Add to cart failed — releasing claim on %s", target))
			return false
		}
	}

	// Overflow: try largest in-stock even if claimed (non-shared mode)
	if !s.config.SharedSizeMode {
		for _, overflowTarget := range s.targetSizes {
			overflowInfo, ok := sizes[overflowTarget]
			if !ok || !overflowInfo.InStock {
				continue
			}
			s.log.Info(fmt.Sprintf("Overflow: buying size %s (largest in-stock)", overflowTarget))
			if s.config.AutoAddToCart {
				if s.addToCart(overflowInfo.Element) {
					s.carted = true
					if s.config.AutoCheckout {
						if s.proceedCheckout() {
							s.confirmOrder()
						}
					}
					return true
				}
				s.log.Warning(fmt.Sprintf("Overflow add-to-cart failed for %s", overflowTarget))
				return false
			}
			return false
		}
	}

	return false
}

// ── Main Entry Point ─────────────────────────────────────────

// Run is the main entry point for an account session.
// With drop_time configured: pre-login + standby → instant reload at drop.
// Without drop_time: immediate monitoring (original behavior, but faster).
func (s *AccountSession) Run() {
	s.startTime = time.Now()
	s.log.Info(fmt.Sprintf("Starting session for %s", s.account.Email))

	defer s.cleanup()

	// Setup browser
	if err := s.setup(); err != nil {
		s.log.Error(fmt.Sprintf("Browser setup failed: %v", err))
		return
	}

	// Login
	if !s.login() {
		s.log.Error("Login failed — aborting session")
		return
	}

	// Load product page
	s.log.Info(fmt.Sprintf("Loading: %s", s.config.ProductURL))
	if !s.loadPage() {
		s.log.Error("Could not load product page")
		return
	}

	s.logProductInfo()

	// ── Standby: wait for drop signal ──
	if s.dropSignal != nil {
		s.log.Success("STANDBY — logged in, on product page, waiting for DROP...")
		<-s.dropSignal
		s.log.Success("DROP TIME! Reloading product page...")
		if !s.reloadPage() {
			s.log.Warning("Reload failed at drop time — re-navigating")
			s.loadPage()
		}
	}

	// ── High-frequency monitoring loop ──
	s.monitorLoop()
}

// monitorLoop runs the high-frequency stock-checking loop.
func (s *AccountSession) monitorLoop() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for !s.shared.ShouldStop() && !s.carted {
		s.checkCount++
		elapsed := time.Since(s.startTime).Truncate(time.Second)

		// Throttle console output: header every 5 checks or first check
		if s.checkCount == 1 || s.checkCount%5 == 0 {
			consoleMu.Lock()
			fmt.Printf("\n%s── [%s] Check #%d | %s ──%s\n",
				colorCyan, s.Label(), s.checkCount, elapsed, colorReset)
			consoleMu.Unlock()
		}

		// Reload page (skip first check — already on product page)
		if s.checkCount > 1 {
			if !s.reloadPage() {
				s.retryCount++
				if s.retryCount >= s.config.MaxRetries {
					s.log.Warning("Max retries — re-navigating")
					s.loadPage()
					s.retryCount = 0
				}
				<-ticker.C
				continue
			}
			s.retryCount = 0
		}

		// Check sizes
		sizes := s.checkSizes()
		if len(sizes) == 0 {
			s.log.Warning("No sizes found")
			<-ticker.C
			continue
		}

		s.printSizes(sizes)

		if s.tryPurchase(sizes) {
			return
		}

		<-ticker.C
	}
}

// cleanup closes browser resources.
func (s *AccountSession) cleanup() {
	elapsed := time.Since(s.startTime).Truncate(time.Second)
	s.log.Info(fmt.Sprintf("Session ended | Checks: %d | Carted: %v | Duration: %s",
		s.checkCount, s.carted, elapsed))

	if s.carted {
		if s.config.CloseAfterPurchase {
			s.log.Info("Purchase complete — closing browser automatically")
			time.Sleep(1 * time.Second)
		} else {
			s.log.Info("Browser stays open for review. Close manually.")
			time.Sleep(30 * time.Second)
		}
	}

	// ── Cookie Persistence: save cookies before closing ──
	if s.loggedIn && s.context != nil {
		s.saveCookies()
	}

	// Close playwright objects in reverse order
	if s.page != nil {
		s.page.Close()
	}
	if s.context != nil {
		s.context.Close()
	}
	if s.browser != nil {
		s.browser.Close()
	}
	if s.pw != nil {
		s.pw.Stop()
	}
}

// saveCookies persists the browser session cookies to disk.
func (s *AccountSession) saveCookies() {
	state, err := s.context.StorageState()
	if err != nil {
		s.log.Warning(fmt.Sprintf("Failed to get storage state: %v", err))
		return
	}

	// Ensure cookies directory exists
	os.MkdirAll(s.config.CookiesDir, 0755)

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		s.log.Warning(fmt.Sprintf("Failed to serialize cookies: %v", err))
		return
	}

	if err := os.WriteFile(s.cookiePath, data, 0644); err != nil {
		s.log.Warning(fmt.Sprintf("Failed to save cookies: %v", err))
		return
	}

	s.log.Success(fmt.Sprintf("Cookies saved → %s (%d bytes)", s.cookiePath, len(data)))
}

// ── Sound Alert ──────────────────────────────────────────────

// playAlert plays a system beep (Windows) or terminal bell (cross-platform).
func playAlert() {
	// Use terminal bell as cross-platform fallback
	for i := 0; i < 5; i++ {
		fmt.Print("\a")
		time.Sleep(200 * time.Millisecond)
	}
}
