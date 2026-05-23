// orchestrator.go — Multi-account orchestrator using Goroutines + buffered channel semaphore
package main

import (
	"fmt"
	"runtime"
	"sync"
	"time"
)

// Orchestrator manages multiple AccountSessions running concurrently.
// It uses a buffered channel as a semaphore to limit the number of
// simultaneously running browser instances.
type Orchestrator struct {
	config   *Config
	accounts []Account
	shared   *SharedState
	sessions []*AccountSession
	logsDir  string

	// Buffered channel acts as a counting semaphore.
	// Only maxConcurrent goroutines can hold a "slot" at once.
	sem chan struct{}

	// Standby coordination
	dropTime   time.Time
	dropSignal chan struct{} // closed at drop time to wake all standby sessions
}

// NewOrchestrator creates a new multi-account orchestrator.
func NewOrchestrator(cfg *Config, accounts []Account, logsDir string) *Orchestrator {
	return &Orchestrator{
		config:   cfg,
		accounts: accounts,
		shared:   NewSharedState(),
		logsDir:  logsDir,
		sem:      make(chan struct{}, cfg.MaxConcurrent),
	}
}

// Run starts all account sessions with concurrency control.
// Dispatches to standby mode if drop_time is configured.
func (o *Orchestrator) Run() {
	PrintBanner(o.accounts, o.config)

	// Parse drop_time if configured
	hasDropTime := false
	if o.config.DropTime != "" {
		if t, err := time.Parse(time.RFC3339, o.config.DropTime); err == nil {
			o.dropTime = t
			o.dropSignal = make(chan struct{})
			hasDropTime = true
		} else {
			fmt.Printf("%s[!] Invalid drop_time format (use RFC3339): %v%s\n", colorRed, err, colorReset)
		}
	}

	if hasDropTime && time.Until(o.dropTime) > 30*time.Second {
		o.runStandby()
	} else {
		if hasDropTime {
			fmt.Printf("%s[!] Drop time too close or in the past — running in immediate mode%s\n", colorYellow, colorReset)
		}
		o.runImmediate()
	}
}

// runStandby launches all accounts early for pre-login, then fires at drop time.
func (o *Orchestrator) runStandby() {
	waitDuration := time.Until(o.dropTime)
	fmt.Printf("%s[*] DROP TIME: %s (in %s)%s\n",
		colorYellow, o.dropTime.Format("15:04:05"), waitDuration.Truncate(time.Second), colorReset)
	fmt.Printf("%s[*] Launching ALL %d accounts for pre-login standby...%s\n\n",
		colorGreen, len(o.accounts), colorReset)

	// Use a larger semaphore so ALL accounts can start browsers simultaneously
	standbySem := make(chan struct{}, len(o.accounts))

	var wg sync.WaitGroup

	for _, acc := range o.accounts {
		session := NewAccountSession(acc, o.config, o.shared, o.logsDir)
		session.dropSignal = o.dropSignal
		o.sessions = append(o.sessions, session)

		wg.Add(1)
		go func(s *AccountSession) {
			defer wg.Done()
			standbySem <- struct{}{}
			s.Run()
			<-standbySem
		}(session)

		// Stagger browser launches slightly to avoid thundering herd
		time.Sleep(200 * time.Millisecond)
	}

	// Wait until drop time
	waitDuration = time.Until(o.dropTime)
	if waitDuration > 0 {
		fmt.Printf("%s[*] All accounts in standby. Waiting %s for drop...%s\n",
			colorCyan, waitDuration.Truncate(time.Second), colorReset)

		// Sleep until 500ms before drop, then busy-wait for precision
		if waitDuration > 500*time.Millisecond {
			time.Sleep(waitDuration - 500*time.Millisecond)
		}
		for time.Now().Before(o.dropTime) {
			runtime.Gosched()
		}
	}

	// FIRE: close the drop signal channel to wake ALL standby sessions
	close(o.dropSignal)
	fmt.Printf("\n%s[DROP] All accounts activated!%s\n\n", colorGreen, colorReset)

	wg.Wait()
	o.printFinalSummary()
}

// runImmediate starts monitoring immediately (no drop_time configured).
func (o *Orchestrator) runImmediate() {
	fmt.Printf("%s[*] %d accounts queued, %d running at once...%s\n\n",
		colorGreen, len(o.accounts), o.config.MaxConcurrent, colorReset)

	var wg sync.WaitGroup

	for _, acc := range o.accounts {
		session := NewAccountSession(acc, o.config, o.shared, o.logsDir)
		o.sessions = append(o.sessions, session)

		wg.Add(1)
		go func(s *AccountSession) {
			defer wg.Done()
			o.runWithSlot(s)
		}(session)

		// Stagger goroutine starts slightly to avoid thundering herd
		time.Sleep(300 * time.Millisecond)
	}

	wg.Wait()
	o.printFinalSummary()
}

// runWithSlot acquires a semaphore slot, runs the session, then releases.
func (o *Orchestrator) runWithSlot(session *AccountSession) {
	consoleMu.Lock()
	fmt.Printf("%s[Queue] %s waiting for slot...%s\n", colorYellow, session.Label(), colorReset)
	consoleMu.Unlock()

	o.sem <- struct{}{}

	if o.shared.ShouldStop() {
		<-o.sem
		return
	}

	consoleMu.Lock()
	fmt.Printf("%s[Slot]  %s -> starting!%s\n", colorGreen, session.Label(), colorReset)
	consoleMu.Unlock()

	session.Run()

	<-o.sem
	consoleMu.Lock()
	fmt.Printf("%s[Slot]  %s released.%s\n", colorGray, session.Label(), colorReset)
	consoleMu.Unlock()
}

// Stop signals all sessions to stop.
func (o *Orchestrator) Stop() {
	o.shared.SetStop()
}

// printFinalSummary prints the final run summary.
func (o *Orchestrator) printFinalSummary() {
	purchased := make(map[string]bool)
	o.shared.mu.Lock()
	for size, claimed := range o.shared.PurchasedSizes {
		if claimed {
			purchased[size] = true
		}
	}
	o.shared.mu.Unlock()

	PrintSummary(o.sessions, purchased, o.logsDir)
}
