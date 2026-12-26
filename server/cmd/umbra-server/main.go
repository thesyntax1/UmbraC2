// Command umbra-server is the UmbraC2 team server: an asynchronous,
// multi-agent C2 backend that speaks the umbra/v1 protocol over TCP and HTTP.
//
// Quick start (development):
//
//	export UMBRA_AGENT_PSK=$(umbra-server -gen-psk)
//	export UMBRA_OPERATOR_TOKENS="operator1:$(umbra-server -gen-token)"
//	umbra-server -config deploy/server.dev.json
//
// See docs/OPERATIONS.md for production deployment.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/alias"
	"github.com/thesyntax1/UmbraC2/server/internal/approval"
	"github.com/thesyntax1/UmbraC2/server/internal/armory"
	"github.com/thesyntax1/UmbraC2/server/internal/artifact"
	"github.com/thesyntax1/UmbraC2/server/internal/audit"
	"github.com/thesyntax1/UmbraC2/server/internal/backup"
	"github.com/thesyntax1/UmbraC2/server/internal/baseline"
	"github.com/thesyntax1/UmbraC2/server/internal/canary"
	"github.com/thesyntax1/UmbraC2/server/internal/casefile"
	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/dash"
	"github.com/thesyntax1/UmbraC2/server/internal/dnstun"
	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/hook"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/hunt"
	"github.com/thesyntax1/UmbraC2/server/internal/link"
	"github.com/thesyntax1/UmbraC2/server/internal/mtls"
	"github.com/thesyntax1/UmbraC2/server/internal/note"
	"github.com/thesyntax1/UmbraC2/server/internal/onboard"
	"github.com/thesyntax1/UmbraC2/server/internal/otp"
	"github.com/thesyntax1/UmbraC2/server/internal/pivot"
	"github.com/thesyntax1/UmbraC2/server/internal/rbac"
	"github.com/thesyntax1/UmbraC2/server/internal/rhythm"
	"github.com/thesyntax1/UmbraC2/server/internal/silence"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
	"github.com/thesyntax1/UmbraC2/server/internal/tagrule"
	"github.com/thesyntax1/UmbraC2/server/internal/vpn"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "umbra-server: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	return runWith(flag.CommandLine, os.Stdout)
}

// runWith is run with the flag set and the stream to print on.
//
// It is the same program: run passes the process flags and stdout, and a test
// passes its own set and a buffer, because the flags of a process can only be
// parsed once and the answer of half of them is what they print.
func runWith(fs *flag.FlagSet, out io.Writer) error {
	var (
		cfgPath    = fs.String("config", "", "path to the JSON configuration file")
		agentAddr  = fs.String("listen-agent", "", "override server.agent_listen")
		opAddr     = fs.String("listen-operator", "", "override server.operator_listen")
		httpAddr   = fs.String("listen-http", "", "override server.http_listen (\"\" disables HTTP)")
		dataPath   = fs.String("data", "", "override server.data_file")
		logLevel   = fs.String("log-level", "", "debug|info|warn|error")
		genPSK     = fs.Bool("gen-psk", false, "print a fresh 32-byte agent PSK and exit")
		genToken   = fs.Bool("gen-token", false, "print a fresh 32-byte operator token and exit")
		genConfig  = fs.Bool("gen-config", false, "print the default configuration as JSON and exit")
		genSPKI    = fs.String("gen-spki", "", "print the pinned public key of a certificate and exit")
		backupDir  = fs.String("backup", "", "copy the data set (state, ledger, stores) into this directory with a manifest and exit; the keys are never included")
		restoreDir = fs.String("restore", "", "restore the data set from this backup directory and exit; existing files are set aside as .pre-restore")
		printVer   = fs.Bool("version", false, "print the version and exit")
	)
	fs.Parse(os.Args[1:])

	switch {
	case *printVer:
		fmt.Fprintf(out, "umbra-server %s (protocol umbra/v1)\n", hub.Version)
		return nil
	case *genPSK, *genToken:
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		fmt.Fprintln(out, hex.EncodeToString(b))
		return nil
	case *genConfig:
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(config.Default().Server)
	case *genSPKI != "":
		// The pinned public key of a certificate: what the operator
		// writes into the configuration of the server and into the
		// command line of the console.
		fingerprint, err := mtls.SPKIOfFile(*genSPKI)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, fingerprint)
		return nil
	case *backupDir != "" || *restoreDir != "":
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		applyOverrides(cfg, *agentAddr, *opAddr, *httpAddr, *dataPath, *logLevel)
		if *backupDir != "" {
			m, err := backup.Write(*backupDir, cfg.Server.DataFile, cfg.Server.AuditFile)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "backup in %s: %s\n", *backupDir, backup.Summary(m))
			return nil
		}
		m, err := backup.Restore(*restoreDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "restored from %s: %s\n", *restoreDir, backup.Summary(m))
		return nil
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	applyOverrides(cfg, *agentAddr, *opAddr, *httpAddr, *dataPath, *logLevel)

	logger := newLogger(cfg.Server.LogLevel)
	slog.SetDefault(logger)

	st, err := store.Open(cfg.Server.DataFile)
	if err != nil {
		return err
	}
	if st.Recovered() {
		// Falling back to the previous generation means the last few seconds of
		// state are gone; say so instead of pretending the load was clean.
		logger.Warn("state recovered from the backup generation",
			"path", cfg.Server.DataFile+".bak",
			"note", "recent tasks or claims may be missing")
	}
	// Background saves must not fail silently: losing the queue is invisible
	// to operators until they restart.
	st.SetSaveErrorHandler(func(err error) {
		logger.Warn("background state save failed", "err", err)
	})
	h := hub.New(cfg, st, logger)
	srv := link.New(cfg, h, logger)

	// Pivoting: agent callback sessions, SOCKS5 proxies and port forwards.
	// The manager is always created, but it only opens a session when an
	// operator asks for a tunnel.
	pivotMgr := pivot.New(h, logger)
	pivotMgr.SetDeny(pivotDenyRules(cfg.Server.PivotDeny))
	// The peer link is authenticated with the agent key: the beacons of
	// one team already share it.
	pivotMgr.SetPSK(cfg.Keyring.AgentPSK)
	srv.SetPivot(pivotMgr)

	// Extensions: a signed catalogue of post-exploitation modules.
	armoryReg, err := armory.New(armory.Options{
		Dir:           cfg.Server.ArmoryDir,
		PublicKeyPath: cfg.Server.ArmoryKey,
		Log:           logger,
	})
	if err != nil {
		return err
	}
	srv.SetArmory(armoryReg)
	if armoryReg.PublicKey() == nil {
		logger.Warn("armory signature checking is disabled: no armory_key configured")
	}

	// The server-side file store: the operator drops a file here once and
	// pushes it to every host that needs it.  It lives next to the state
	// file, so a deployment that already gives the server a writable data
	// directory needs no extra setup.
	//
	// The store is sealed when the configuration gives a key: the files
	// the operator stored on the server are then encrypted at rest, and
	// a store that cannot be opened with the key refuses to open at all.
	artifactStore, err := openArtifactStore(cfg)
	if err != nil {
		return err
	}
	srv.SetArtifact(artifactStore)
	logger.Info("artifact store ready", "dir", artifactStore.Dir(), "encrypted", artifactStore.Encrypted())

	// The runtime command namespace: named task templates.  The built-in
	// ones are the one-liners everybody types; the team can replace them.
	//
	// The namespace is shared, so it lives next to the state file: the
	// template one operator wrote has to be there for the next one.
	aliases := alias.NewWithDefaults()
	aliases.SetPath(aliasPath(cfg.Server.DataFile))
	if err := aliases.Load(); err != nil {
		logger.Warn("the command namespace could not be read", "err", err)
	}
	srv.SetAliases(aliases)

	// The catalogue of the indicators the team hunts with.  It is
	// shared by the team and it outlives the engagement: an indicator
	// that was found once is worth checking everywhere, so the
	// catalogue lives next to the state file.
	huntCatalogue := hunt.New()
	huntCatalogue.SetPath(huntPath(cfg.Server.DataFile))
	if err := huntCatalogue.Load(); err != nil {
		logger.Warn("the indicator catalogue could not be read", "err", err)
	}
	srv.SetHunt(huntCatalogue)

	// The evidence files: the cases the operator hands over when the
	// engagement ends.  The chain of custody of every case lives here.
	caseRegistry := casefile.New()
	caseRegistry.SetPath(casePath(cfg.Server.DataFile))
	if err := caseRegistry.Load(); err != nil {
		logger.Warn("the case registry could not be read", "err", err)
	}
	srv.SetCases(caseRegistry)

	// The two-person rule: the queue of the requests that wait for a
	// second pair of eyes.  The queue is shared by the team, so it
	// lives next to the state file: a request one operator wrote has
	// to be there for the operator who decides it.
	approvals := approval.New()
	approvals.SetPath(approvalPath(cfg.Server.DataFile))
	if err := approvals.Load(); err != nil {
		logger.Warn("the queue of approvals could not be read", "err", err)
	}
	srv.SetApprovals(approvals)

	// The tripwires: the canaries the team planted on the hosts.  The
	// ledger outlives the engagement, so it lives next to the state
	// file as well.
	canaries := canary.New()
	canaries.SetPath(canaryPath(cfg.Server.DataFile))
	if err := canaries.Load(); err != nil {
		logger.Warn("the ledger of the canaries could not be read", "err", err)
	}
	srv.SetCanaries(canaries)

	// The second factor of the operator: the secrets of the codes that
	// are asked for when a console connects.  The file belongs to the
	// server alone, so it lives next to the state file with the same
	// care.
	otpRegistry := otp.New()
	otpRegistry.SetPath(otpPath(cfg.Server.DataFile))
	// The secrets are sealed at rest when the server was given a vault
	// key: a file that is only 0600 is protected against the wrong
	// reader and not against the disk itself, and a backup of the disk is
	// a second copy of every second factor the team owns.  The key is
	// derived with a label of its own, so a sealed secret of the second
	// factors never opens with the key of the credentials.
	if raw := strings.TrimSpace(cfg.Server.VaultKey); raw != "" {
		key := crypt.HkdfSHA256([]byte(raw), []byte("umbra/v1/otp"), []byte("second-factor"), 32)
		if err := otpRegistry.SetKey(key); err != nil {
			logger.Warn("the registry of the second factors stays unsealed", "err", err)
		}
	}
	if err := otpRegistry.Load(); err != nil {
		logger.Warn("the registry of the second factors could not be read", "err", err)
	}
	if otpRegistry.Sealed() {
		logger.Info("the registry of the second factors is sealed at rest")
	} else if len(cfg.Server.VaultKey) == 0 {
		logger.Warn("the registry of the second factors is not sealed: set vault_key")
	}
	srv.SetOTP(otpRegistry)

	// The notes of the team about the hosts: the lines the team writes
	// on the page of a host, the way a file is annotated and the way
	// somebody else reads it later.
	notes := note.New()
	notes.SetPath(notePath(cfg.Server.DataFile))
	if err := notes.Load(); err != nil {
		logger.Warn("the note ledger could not be read", "err", err)
	}
	srv.SetNotes(notes)

	// The wires to the outside world: the URLs the events of the day
	// are posted to, and the secrets that sign the posts.  The file is
	// written for the server alone, because a wire anybody can speak
	// on is a wire the team did not choose.
	hooks := hook.New()
	hooks.SetPath(hookPath(cfg.Server.DataFile))
	if err := hooks.Load(); err != nil {
		logger.Warn("the ledger of the wires could not be read", "err", err)
	}
	srv.SetHooks(hooks)

	// The rhythm of the beacons: the moments the check-ins arrived.
	// The registry keeps moments, not bytes, and it lives in memory —
	// the shape of a host is the shape of today, not the archaeology
	// of last month.
	rhythmReg := rhythm.New()
	srv.SetRhythm(rhythmReg)

	// The timeline of the engagement: every moment a host acted, the stage
	// of the intrusion it belongs to, and how long the whole thing ran with
	// somebody else's fleet watching.  In memory beside the rhythm, for the
	// same reason -- a dwell is today's engagement, not last month's.
	srv.SetDwell(dwell.New())

	// The watches of the silences: the promises to say the word when a
	// host has been quiet too long.  The ledger lives beside the state
	// file, so a restart does not forget who promised to worry.
	silences := silence.New()
	silences.SetPath(silencePath(cfg.Server.DataFile))
	if err := silences.Load(); err != nil {
		logger.Warn("the ledger of the silences could not be read", "err", err)
	}
	srv.SetSilences(silences)

	// The shelf of the welcome packs: the first five minutes of a new
	// host, written down once and fired the moment the host first
	// calls home.  The ledger lives beside the state file, and the
	// packs queue their stages through the hub like any other work.
	onboards := onboard.New()
	onboards.SetPath(onboardPath(cfg.Server.DataFile))
	if err := onboards.Load(); err != nil {
		logger.Warn("the shelf of the playbooks could not be read", "err", err)
	}
	srv.SetOnboards(onboards)

	// The sorting hat: the rules that fit a tag on the head of a host
	// that calls home.  The ledger lives beside the state file, and
	// the tags go out through the same path as agents.tag, so every
	// colouring has its event and its audit line.
	tagRules := tagrule.New()
	tagRules.SetPath(tagrulePath(cfg.Server.DataFile))
	if err := tagRules.Load(); err != nil {
		logger.Warn("the shelf of the rules could not be read", "err", err)
	}
	srv.SetTagRules(tagRules)

	// The baseline of the watched paths: the size, the digest and the
	// drift of each, on the hosts the team watches.  The file belongs
	// to the team, so it lives beside the state file.
	baselineReg := baseline.New()
	baselineReg.SetPath(baselinePath(cfg.Server.DataFile))
	if err := baselineReg.Load(); err != nil {
		logger.Warn("the baseline could not be read", "err", err)
	}
	srv.SetBaseline(baselineReg)

	// The layer-3 tunnel between the console and the beacons.
	if cfg.Server.VPNListen != "" {
		vpnSrv, err := vpn.New(vpn.Config{
			Listen:       cfg.Server.VPNListen,
			Network:      cfg.Server.VPNNetwork,
			AgentKeys:    [][]byte{cfg.Keyring.AgentPSK},
			OperatorKeys: operatorKeys(cfg),
		}, logger)
		if err != nil {
			return err
		}
		if err := vpnSrv.Start(); err != nil {
			return err
		}
		srv.SetVPN(vpnSrv)
		defer func() { _ = vpnSrv.Close() }()
	}

	// The DNS tunnel: the fallback for networks where nothing else gets
	// through.  It only answers for its own domain.
	if cfg.Server.DNSListen != "" {
		dnsSrv := dnstun.New(dnstun.Config{
			Listen: cfg.Server.DNSListen,
			Domain: cfg.Server.DNSDomain,
		}, logger)
		if err := dnsSrv.Start(); err != nil {
			return err
		}
		srv.SetDNS(dnsSrv)
		defer func() { _ = dnsSrv.Close() }()
	}

	// The mutual TLS listener.  A peer has to present a certificate that the
	// client CA signed, so a stolen token alone is not enough to take over an
	// operation.
	if cfg.Server.TLSListen != "" {
		tlsSrv, err := mtls.Load(mtls.Options{
			CertFile:          cfg.Server.TLSCert,
			KeyFile:           cfg.Server.TLSKey,
			ClientCAFile:      cfg.Server.TLSClientCA,
			ClientCN:          cfg.Server.TLSClientCN,
			ClientSPKI:        cfg.Server.TLSClientSPKI,
			RequireClientCert: true,
			MinVersion:        "1.3",
		})
		if err != nil {
			return err
		}
		srv.SetTLS(tlsSrv.Config)
		logger.Info("mutual TLS listener enabled",
			"cert", cfg.Server.TLSCert,
			"client_ca", cfg.Server.TLSClientCA)
	}

	auditLog, err := audit.Open(audit.Options{
		Path:     cfg.Server.AuditFile,
		MaxBytes: int64(cfg.Server.AuditMaxSizeMB) << 20,
		Keep:     cfg.Server.AuditKeepFiles,
	})
	if err != nil {
		return err
	}
	defer func() {
		if err := auditLog.Close(); err != nil {
			logger.Warn("audit close", "err", err)
		}
	}()
	srv.SetAudit(auditLog)
	if auditLog.Enabled() {
		logger.Info("operator audit log enabled", "file", auditLog.Path(),
			"keep_files", auditLog.Keep())
	} else {
		logger.Warn("operator audit log disabled (audit_file is empty)")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		return err
	}

	// The mail transport: the beacon mails its frames to the SMTP listener
	// and fetches the answer from its mailbox with POP3.  It is the
	// transport for a network where the mail server is the only thing
	// that gets through.
	if cfg.Server.SMTPListen != "" {
		mailSrv := link.NewMailServer(srv, cfg.Keyring.AgentPSK, cfg.Server.MailDomain)
		if err := mailSrv.Start(ctx, cfg.Server.SMTPListen, cfg.Server.POP3Listen); err != nil {
			return err
		}
		logger.Info("mail transport enabled",
			"smtp", cfg.Server.SMTPListen, "pop3", cfg.Server.POP3Listen)
	}

	// The object transport: the beacon reads its work from one bucket and
	// writes its results into another.
	if cfg.Server.S3Listen != "" {
		s3Srv := link.NewS3Server(srv, cfg.Keyring.AgentPSK, cfg.Server.S3Region)
		s3Srv.TasksBucket = cfg.Server.S3TasksBucket
		s3Srv.ResultsBucket = cfg.Server.S3ResultsBucket
		if err := s3Srv.Start(ctx, cfg.Server.S3Listen); err != nil {
			return err
		}
		defer func() { s3Srv.Close() }()
	}

	// The operator's web dashboard: the inventory, the tasks and the event
	// stream on a second screen.  It accepts the operator tokens, so it is
	// as protected as the console, and it can be told to be read-only.
	if cfg.Server.DashboardListen != "" {
		token := firstOperatorToken(cfg)
		if token == "" {
			logger.Warn("the dashboard is disabled: no operator token is configured")
		} else {
			dashSrv := dash.New(dash.Config{
				Listen: cfg.Server.DashboardListen,
				// Every operator's token, with the role it carries.  The
				// single Token below is what a one-operator deployment
				// already had; this is what a team needs, because a person
				// who signs in should be able to sign in with their own
				// token and get their own role -- and a viewer who signs in
				// must not run commands as an admin.
				Tokens:   operatorTokens(cfg),
				Token:    token,
				ReadOnly: cfg.Server.DashboardReadOnly,
				// The dashboard draws the pivots, so it needs the
				// picture of the reach.
				Topology: func() any { return pivotMgr.Topology() },
				// The dashboard runs the operator commands with the
				// role of the operator it belongs to.
				Role:     dashboardRole(cfg),
				Dispatch: srv.DispatchOperator,
			}, h, logger)
			go func() {
				if err := dashSrv.Serve(ctx); err != nil {
					logger.Error("the dashboard stopped", "error", err)
				}
			}()
		}
	}

	// A persistent SOCKS5 proxy is opened as soon as its agent is reachable.
	// The agent may only come online later, so the loop keeps trying until it
	// succeeds and then keeps the tunnel alive.
	if cfg.Server.SocksListen != "" {
		go keepSocksOpen(ctx, pivotMgr, cfg, logger)
	}
	// Recurring tasks are driven from the hub, so they survive restarts (the
	// schedule lives in the store) and fire regardless of which transport the
	// agent uses.
	h.StartScheduler(ctx)
	logFingerprints(logger, cfg)
	logger.Warn("this build is for authorised lab use only")

	// Persist state periodically so a crash loses at most a few seconds.
	persist := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := st.Save(); err != nil {
					logger.Warn("state save failed", "err", err)
				}
			case <-persist:
				return
			}
		}
	}()

	// The queue of the two-person rule is swept every minute: a request
	// that nobody decided goes stale on its own, and the ledger on the
	// disk says so even when nobody opens the queue.
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if n := approvals.Expire(); n > 0 {
					if err := approvals.Save(); err != nil {
						logger.Warn("the queue of approvals could not be saved", "err", err)
					}
				}
			case <-persist:
				return
			}
		}
	}()

	// The watches of the silences are swept often enough to be news and
	// slowly enough to not be the event themselves: a host that went
	// quiet becomes an `agent.silent` event, and the consoles and the
	// wires learn of the nothing the way they learn of everything.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				now := time.Now().UTC()
				srv.SweepSilences(now)
				if srv.Pivot != nil {
					// The landlady of the doors sweeps on the same
					// round: a door with a lease closes itself.
					srv.Pivot.SweepLeases(now)
				}
				// A hold and a freeze may carry their own end: the
				// hand lets go, and the team is told that it did.
				for _, hold := range srv.Hub.SweepHolds(now) {
					srv.Hub.Emit(hub.Event{Kind: "queue.released",
						AgentID: hold.AgentID,
						Data: map[string]any{
							"by": "the clock", "held_by": hold.By,
							"held_sec": int64(now.Sub(hold.Since).Seconds()),
							"expired":  true,
						}})
				}
				if moment, ended := srv.SweepFreeze(now); ended {
					srv.Hub.Emit(hub.Event{Kind: "engagement.thawed",
						Data: map[string]any{
							"by": "the clock", "held_by": moment.By,
							"held_sec": int64(now.Sub(moment.Since).Seconds()),
							"expired":  true,
						}})
				}
			case <-persist:
				return
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	logger.Info("shutting down")
	cancel()
	close(persist)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Warn("shutdown", "err", err)
	}
	pivotMgr.CloseAll()
	if err := st.Flush(); err != nil {
		logger.Warn("final state save failed", "err", err)
	}
	logger.Info("stopped")
	return nil
}

// firstOperator returns the name of the operator the dashboard belongs to: the
// first one by name that has a token.
//
// It is a name and not a token because the dashboard needs two things from one
// operator -- the token it accepts and the role it runs with -- and reading them
// from two walks of a map is how a dashboard comes to accept alice's token and
// run with bob's role.  The walk is over sorted names, so two starts of the same
// server pick the same operator.
func firstOperator(cfg *config.Config) string {
	names := make([]string, 0, len(cfg.Keyring.Operators))
	for name := range cfg.Keyring.Operators {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if len(cfg.Keyring.Operators[name]) > 0 {
			return name
		}
	}
	return ""
}

// firstOperatorToken returns the token of the first operator.
//
// The dashboard uses one token: the one of the first operator in the
// keyring.  A deployment that wants a token of its own can give the
// dashboard the token of a dedicated operator identity.
func firstOperatorToken(cfg *config.Config) string {
	name := firstOperator(cfg)
	if name == "" {
		return ""
	}
	return string(cfg.Keyring.Operators[name])
}

// operatorTokens maps each operator's token to that operator's role, which
// is what lets the dashboard accept a token of any operator and run its
// commands with the role that operator actually has.
//
// A token that two operators share is one credential with two roles, and the
// weaker role wins: the dashboard must not be a way to turn a viewer's token
// into an admin's by naming the admin first.
func operatorTokens(cfg *config.Config) map[string]string {
	out := make(map[string]string, len(cfg.Keyring.Operators))
	for name, token := range cfg.Keyring.Operators {
		if len(token) == 0 {
			continue
		}
		role := cfg.Keyring.Roles[name]
		if !rbac.Valid(role) {
			role = rbac.Viewer
		}
		if existing, seen := out[string(token)]; seen {
			// The weaker role wins.  AtLeast(existing, role) is true when the
			// role already recorded is the stronger one, which is exactly
			// when the one being looked at is the weaker -- so that is when
			// it replaces it.  The other direction would make the result
			// depend on the order Go happened to walk the map, and half the
			// time it would be the admin's role on a viewer's token.
			if rbac.AtLeast(existing, role) {
				out[string(token)] = role
			}
			continue
		}
		out[string(token)] = role
	}
	return out
}

// operatorKeys returns every operator token as a tunnel credential.
func operatorKeys(cfg *config.Config) [][]byte {
	out := make([][]byte, 0, len(cfg.Keyring.Operators))
	for _, tok := range cfg.Keyring.Operators {
		if len(tok) > 0 {
			out = append(out, tok)
		}
	}
	return out
}

// dashboardRole is the role the dashboard runs the operator commands with.
//
// The dashboard uses the token of the first operator, so it runs with the
// role of *that* operator: a viewer token on the dashboard is a viewer
// everywhere, and the role table is checked by the server.  The name comes from
// the same function as the token; while this walked the map on its own, a
// deployment with a viewer `alice` and an admin `bob` gave the dashboard
// alice's token with bob's role, and the dashboard could do what alice cannot.
func dashboardRole(cfg *config.Config) string {
	name := firstOperator(cfg)
	if name == "" {
		return rbac.Viewer
	}
	return cfg.Keyring.Role(name)
}

// openArtifactStore opens the artifact store, sealed when the
// configuration asks for it.
func openArtifactStore(cfg *config.Config) (*artifact.Store, error) {
	dir := artifactDir(cfg.Server.DataFile)
	key := strings.TrimSpace(cfg.Server.ArtifactKey)
	if key == "" {
		return artifact.Open(dir)
	}
	return artifact.OpenEncrypted(dir, []byte(key))
}

// artifactDir is where the server-side file store lives.
//
// The store sits next to the state file: a deployment already gives the
// server a writable data directory for the queue, and the artifacts belong
// to the same engagement record.
// aliasPath is where the shared command namespace is kept.
func aliasPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "aliases.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "aliases.json")
}

func artifactDir(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "artifacts")
	}
	return filepath.Join(filepath.Dir(dataFile), "artifacts")
}

// huntPath is where the catalogue of the indicators is kept.
//
// The catalogue is shared by the team and it outlives the engagement,
// so it sits next to the state file and not inside it: wiping the
// engagement must not throw away the indicators of last week.
func huntPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "hunt.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "hunt.json")
}

// casePath is where the evidence files are kept.
//
// The cases are the record of the engagement: they have to survive the
// wipe of the engagement and the restart of the server.
func casePath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "cases.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "cases.json")
}

// approvalPath is where the queue of the two-person rule is kept.
//
// The queue belongs to the team and not to one operator: the request
// one operator wrote has to be there for the operator who decides it,
// even after a restart of the server.
func approvalPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "approval.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "approval.json")
}

// baselinePath is where the ledger of the watched paths is kept.
//
// The baseline says what the team watches, and that is not for the
// world: the file is written for the server alone, beside the state
// file.
func baselinePath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "baseline.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "baseline.json")
}

// notePath is where the ledger of the notes of the team is kept.
//
// The notes are the words of the team, not of the world: the file is
// written for the server alone and it lives beside the state file.
func notePath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "notes.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "notes.json")
}

// hookPath is where the ledger of the wires to the outside world is
// kept.
//
// The ledger holds the secrets the posts are signed with, so it is
// written for the server alone and it lives beside the state file.
func hookPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "hooks.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "hooks.json")
}

// silencePath is where the ledger of the watches of the silences is
// kept: the promises to worry survive a restart.
func silencePath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "silences.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "silences.json")
}

// tagrulePath is where the ledger of the sorting hat is kept.
//
// The rules of the hat tell a reader what the fleet is named after —
// which is an intelligence summary of its own — so the file is written
// for the server alone.
func tagrulePath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "tagrules.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "tagrules.json")
}

// otpPath is where the secrets of the second factors are kept.
//
// The file holds the keys of the console, so it is written for the
// server alone and it lives beside the state file.
func otpPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "otp.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "otp.json")
}

// onboardPath is where the ledger of the welcome packs is kept.
//
// The pack must survive a restart: the host that returns after the
// server was bounced is still greeted once, not twice, and the pack
// the team wrote on Friday still waits for the host that comes home
// on Monday.  The file lives beside the state file, for the server
// alone.
func onboardPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "onboard.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "onboard.json")
}

// canaryPath is where the ledger of the tripwires is kept.
//
// The ledger outlives the engagement: a canary that was planted last
// week is still a canary, and the operator who comes back after the
// weekend has to find it.
func canaryPath(dataFile string) string {
	if dataFile == "" {
		return filepath.Join("data", "canary.json")
	}
	return filepath.Join(filepath.Dir(dataFile), "canary.json")
}

// keepSocksOpen maintains the configured persistent SOCKS5 proxy.
//
// The proxy is a single tunnel: when the agent goes away the tunnel dies
// with it, so the loop re-opens it. It never opens a second tunnel while one
// is alive, otherwise every retry would leak a listener.
func keepSocksOpen(ctx context.Context, mgr *pivot.Manager, cfg *config.Config, logger *slog.Logger) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if !socksOpen(mgr, cfg.Server.SocksListen) {
			tun, err := mgr.Open(cfg.Server.SocksAgent, pivot.Options{
				Mode:     pivot.ModeSOCKS,
				Listen:   cfg.Server.SocksListen,
				User:     cfg.Server.SocksUser,
				Password: cfg.Server.SocksPassword,
			})
			if err != nil {
				logger.Debug("persistent socks proxy not open yet", "err", err)
			} else {
				logger.Info("persistent socks proxy open", "listen", tun.Listen, "agent", tun.AgentID)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pivotDenyRules reads the deny list of the configuration.
//
// An entry is "host" or "host:port".  A host without a port refuses every
// port of it; a port of zero in the rule means the same.
func pivotDenyRules(entries []string) []pivot.DenyRule {
	out := make([]pivot.DenyRule, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, port := entry, 0
		if h, p, err := net.SplitHostPort(entry); err == nil {
			host = h
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
		out = append(out, pivot.DenyRule{Host: host, Port: port})
	}
	return out
}

// socksOpen reports whether the persistent proxy is already listening.
func socksOpen(mgr *pivot.Manager, listen string) bool {
	for _, tun := range mgr.List() {
		if tun.Mode == pivot.ModeSOCKS && tun.Listen == listen {
			return true
		}
	}
	return false
}

func applyOverrides(cfg *config.Config, agentAddr, opAddr, httpAddr, dataPath, logLevel string) {
	if agentAddr != "" {
		cfg.Server.AgentListen = agentAddr
	}
	if opAddr != "" {
		cfg.Server.OperatorListen = opAddr
	}
	if httpAddr != "" {
		cfg.Server.HTTPListen = httpAddr
	}
	if dataPath != "" {
		cfg.Server.DataFile = dataPath
	}
	if logLevel != "" {
		cfg.Server.LogLevel = logLevel
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func logFingerprints(logger *slog.Logger, cfg *config.Config) {
	fp := cfg.TokenHashes()
	names := make([]string, 0, len(fp))
	for n := range fp {
		names = append(names, n)
	}
	for _, n := range names {
		// Only fingerprints are ever logged, never the tokens themselves.
		logger.Info("operator token loaded", "operator", n, "sha256_prefix", fp[n])
	}
	if cfg.Server.DataFile != "" {
		if abs, err := filepath.Abs(cfg.Server.DataFile); err == nil {
			logger.Info("state file", "path", abs)
		}
	}
}
