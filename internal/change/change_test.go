package change

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func TestWindowsPreviewAllPublicMeshAndFakeIPExcluded(t *testing.T) {
	ifaces := []platform.Interface{
		{
			Name:  "O'Brien Mesh",
			Index: 17,
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.10.2/32")},
		},
		{
			Name:        "Clash Verge",
			DisplayName: "Mihomo Meta",
			Index:       22,
			Up:          true,
			Kind:        platform.KindTunnel,
			Addrs:       []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		},
		{
			Name:  "Tailscale FakeIP",
			Index: 23,
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.2/30")},
		},
	}

	fake := sysexec.NewFake()
	fake.SetPowerShell(
		`[{"InterfaceIndex":17,"InterfaceAlias":"O'Brien Mesh","NetworkCategory":"Public"},{"InterfaceIndex":22,"InterfaceAlias":"Clash Verge","NetworkCategory":"Public"}]`,
		winNetConnectionProfileScript,
	)
	fake.SetPowerShell(``, winFirewallRulesScript)

	plans, err := PreviewAll(context.Background(), "windows", ifaces, fake)
	if err != nil {
		t.Fatalf("PreviewAll returned error: %v", err)
	}
	if len(plans) != 2 {
		t.Fatalf("expected 2 plans, got %d", len(plans))
	}

	priv, ok := FindPlan(plans, ActionWinMeshPrivate)
	if !ok {
		t.Fatalf("missing plan %s", ActionWinMeshPrivate)
	}
	if !priv.Needed || !priv.RequiresAdmin || priv.ManualOnly {
		t.Fatalf("unexpected win-mesh-private flags: %+v", priv)
	}
	if priv.CLIApply != "tongle fix apply "+ActionWinMeshPrivate {
		t.Fatalf("unexpected CLIApply: %q", priv.CLIApply)
	}
	if priv.CLIRestore != "tongle fix restore --last" {
		t.Fatalf("unexpected CLIRestore: %q", priv.CLIRestore)
	}
	if len(priv.ApplyCmds) != 1 || len(priv.RollbackCmds) != 1 {
		t.Fatalf("expected 1 apply/rollback cmd, got %d/%d", len(priv.ApplyCmds), len(priv.RollbackCmds))
	}
	if !strings.Contains(priv.ApplyCmds[0].Display, "-InterfaceIndex 17 -NetworkCategory Private") {
		t.Fatalf("unexpected apply cmd: %q", priv.ApplyCmds[0].Display)
	}
	if !strings.Contains(priv.RollbackCmds[0].Display, "-InterfaceIndex 17 -NetworkCategory Public") {
		t.Fatalf("unexpected rollback cmd: %q", priv.RollbackCmds[0].Display)
	}
	if _, leaked := priv.Before["Clash Verge"]; leaked {
		t.Fatalf("Fake-IP TUN should be excluded from win-mesh-private: %+v", priv.Before)
	}
	if _, leaked := priv.Before["Tailscale FakeIP"]; leaked {
		t.Fatalf("Fake-IP interface labeled Tailscale should be excluded: %+v", priv.Before)
	}

	fw, ok := FindPlan(plans, ActionWinScopeStreamingFW)
	if !ok {
		t.Fatalf("missing plan %s", ActionWinScopeStreamingFW)
	}
	if !fw.Needed {
		t.Fatalf("expected firewall plan to be needed: %+v", fw)
	}
	if len(fw.ApplyCmds) != 2 || len(fw.RollbackCmds) != 2 {
		t.Fatalf("expected 2 firewall apply/rollback cmds, got %d/%d", len(fw.ApplyCmds), len(fw.RollbackCmds))
	}
	if !strings.Contains(fw.ApplyCmds[0].Display, "@('O''Brien Mesh')") {
		t.Fatalf("expected escaped single quote in TCP rule alias, got %q", fw.ApplyCmds[0].Display)
	}
	if strings.Contains(fw.ApplyCmds[0].Display, "Clash Verge") || strings.Contains(fw.ApplyCmds[0].Display, "Tailscale FakeIP") {
		t.Fatalf("Fake-IP TUN leaked into firewall rule: %q", fw.ApplyCmds[0].Display)
	}
	if !strings.Contains(fw.ApplyCmds[1].Display, "@('3389','47998-48000','48002','48010')") {
		t.Fatalf("expected quoted UDP port range in PowerShell command, got %q", fw.ApplyCmds[1].Display)
	}
	if !strings.Contains(fw.RollbackCmds[0].Display, "Remove-NetFirewallRule -Name 'Tongle-Mesh-Allow-Streaming-TCP'") {
		t.Fatalf("unexpected TCP rollback cmd: %q", fw.RollbackCmds[0].Display)
	}
	if !strings.Contains(fw.RollbackCmds[1].Display, "Remove-NetFirewallRule -Name 'Tongle-Mesh-Allow-Streaming-UDP'") {
		t.Fatalf("unexpected UDP rollback cmd: %q", fw.RollbackCmds[1].Display)
	}
}

func TestWindowsPreviewAllExistingRulesAndPrivateNoOp(t *testing.T) {
	ifaces := []platform.Interface{
		{
			Name:  "Tailscale",
			Index: 9,
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("100.100.1.2/32")},
		},
	}

	fake := sysexec.NewFake()
	fake.SetPowerShell(`{"InterfaceIndex":9,"InterfaceAlias":"Tailscale","NetworkCategory":"Private"}`, winNetConnectionProfileScript)
	fake.SetPowerShell(
		`[{"Name":"Tongle-Mesh-Allow-Streaming-TCP","Enabled":"True","Direction":"Inbound","Action":"Allow","InterfaceAlias":"Tailscale"},{"Name":"Tongle-Mesh-Allow-Streaming-UDP","Enabled":"True","Direction":"Inbound","Action":"Allow","InterfaceAlias":["Tailscale","ZeroTier One"]}]`,
		winFirewallRulesScript,
	)

	plans, err := PreviewAll(context.Background(), "windows", ifaces, fake)
	if err != nil {
		t.Fatalf("PreviewAll returned error: %v", err)
	}
	for _, p := range plans {
		if p.Needed {
			t.Fatalf("expected plan %s to be Needed=false, got %+v", p.ID, p)
		}
		if len(p.ApplyCmds) != 0 {
			t.Fatalf("expected zero apply cmds for %s, got %+v", p.ID, p.ApplyCmds)
		}
	}
}

func TestLinuxPreviewAllActiveInactiveAndMissing(t *testing.T) {
	ifaces := []platform.Interface{
		{
			Name:  "tailscale0",
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.2.5/32")},
		},
		{
			Name:  "tun0",
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/16")},
		},
	}

	t.Run("active with tcp present", func(t *testing.T) {
		fake := sysexec.NewFake()
		fake.Set(`Status: active

To                         Action      From
--                         ------      ----
3389,47984,47989,47990,48010/tcp on tailscale0 ALLOW       Anywhere
`, "ufw", "status")

		plans, err := PreviewAll(context.Background(), "linux", ifaces, fake)
		if err != nil {
			t.Fatalf("PreviewAll error: %v", err)
		}
		p, ok := FindPlan(plans, ActionLinuxUFWAllowMesh)
		if !ok || !p.Needed {
			t.Fatalf("expected needed linux plan, got %+v", plans)
		}
		if len(p.ApplyCmds) != 1 || len(p.RollbackCmds) != 1 {
			t.Fatalf("expected only missing udp rule, got %d/%d", len(p.ApplyCmds), len(p.RollbackCmds))
		}
		wantApply := "ufw allow in on tailscale0 proto udp to any port 3389,47998:48000,48002,48010"
		wantRollback := "ufw delete allow in on tailscale0 proto udp to any port 3389,47998:48000,48002,48010"
		if p.ApplyCmds[0].Display != wantApply {
			t.Fatalf("got apply %q, want %q", p.ApplyCmds[0].Display, wantApply)
		}
		if p.RollbackCmds[0].Display != wantRollback {
			t.Fatalf("got rollback %q, want %q", p.RollbackCmds[0].Display, wantRollback)
		}
	})

	t.Run("inactive", func(t *testing.T) {
		fake := sysexec.NewFake()
		fake.Set("Status: inactive\n", "ufw", "status")
		plans, err := PreviewAll(context.Background(), "linux", ifaces, fake)
		if err != nil {
			t.Fatalf("PreviewAll error: %v", err)
		}
		if len(plans) != 1 || plans[0].Needed {
			t.Fatalf("expected inactive ufw not needed, got %+v", plans)
		}
		if plans[0].Before["ufw"] != "inactive" {
			t.Fatalf("unexpected ufw before state: %+v", plans[0].Before)
		}
	})

	t.Run("missing", func(t *testing.T) {
		fake := sysexec.NewFake()
		plans, err := PreviewAll(context.Background(), "linux", ifaces, fake)
		if err != nil {
			t.Fatalf("PreviewAll error: %v", err)
		}
		if len(plans) != 1 || plans[0].Needed {
			t.Fatalf("expected missing ufw not needed, got %+v", plans)
		}
		if plans[0].Before["ufw"] != "not_installed" {
			t.Fatalf("unexpected ufw before state: %+v", plans[0].Before)
		}
	})
}

func TestMacOSPreviewAllManualOnly(t *testing.T) {
	ifaces := []platform.Interface{
		{
			Name:  "utun4",
			Up:    true,
			Kind:  platform.KindTunnel,
			Addrs: []netip.Prefix{netip.MustParsePrefix("100.88.1.9/32")},
		},
	}

	fake := sysexec.NewFake()
	fake.Set("Firewall is enabled. (State = 1)\n", macSocketFilterFW, "--getglobalstate")
	fake.Set("Firewall stealth mode is on\n", macSocketFilterFW, "--getstealthmode")

	plans, err := PreviewAll(context.Background(), "darwin", ifaces, fake)
	if err != nil {
		t.Fatalf("PreviewAll error: %v", err)
	}
	p, ok := FindPlan(plans, ActionMacOSPFMeshGuide)
	if !ok {
		t.Fatalf("missing %s", ActionMacOSPFMeshGuide)
	}
	if !p.ManualOnly || len(p.ApplyCmds) != 0 || len(p.RollbackCmds) != 0 {
		t.Fatalf("expected manual-only guide with no commands: %+v", p)
	}
	if p.Before["application_firewall"] != "enabled" || p.Before["stealth_mode"] != "enabled" {
		t.Fatalf("unexpected mac firewall state: %+v", p.Before)
	}
	if _, err := Apply(context.Background(), fake, NewStore(t.TempDir()), p); err == nil {
		t.Fatalf("expected Apply to refuse ManualOnly plan")
	}
}

func TestStoreAtomicPermissionsTraversalAndOrdering(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	base := time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)
	s1 := &Snapshot{ID: "snap-1", ActionID: "a1", CreatedAt: base, Status: StatusApplied}
	s2 := &Snapshot{ID: "snap-2", ActionID: "a2", CreatedAt: base.Add(time.Minute), Status: StatusApplied}
	s3 := &Snapshot{ID: "snap-3", ActionID: "a3", CreatedAt: base.Add(2 * time.Minute), Status: StatusRestored}

	for _, s := range []*Snapshot{s1, s2, s3} {
		if err := store.Save(s); err != nil {
			t.Fatalf("Save(%s) error: %v", s.ID, err)
		}
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "snap-1.json"))
		if err != nil {
			t.Fatalf("stat snapshot error: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("got perm %o, want 0600", perm)
		}
	}

	for _, badID := range []string{"../evil", "a/b", `a\b`, "..", ".", ".hidden", "snap..1", ""} {
		if err := store.Save(&Snapshot{ID: badID}); err == nil {
			t.Fatalf("expected Save to reject bad ID %q", badID)
		}
		if _, err := store.Load(badID); err == nil {
			t.Fatalf("expected Load to reject bad ID %q", badID)
		}
	}

	list, err := store.List()
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(list) != 3 || list[0].ID != "snap-3" || list[1].ID != "snap-2" || list[2].ID != "snap-1" {
		t.Fatalf("unexpected ordering: %+v", list)
	}

	latest, err := store.LatestApplied()
	if err != nil {
		t.Fatalf("LatestApplied error: %v", err)
	}
	if latest.ID != "snap-2" {
		t.Fatalf("got latest applied %q, want snap-2", latest.ID)
	}
}

func TestApplyHappyPathSaveFailureAutoRollbackAndRestoreLast(t *testing.T) {
	plan := ActionPlan{
		ID:     ActionLinuxUFWAllowMesh,
		Title:  "测试规则",
		OS:     "linux",
		Before: map[string]string{"ufw": "active"},
		ApplyCmds: []CommandSpec{
			{Program: "ufw", Args: []string{"step1"}, Display: "ufw step1"},
			{Program: "ufw", Args: []string{"step2"}, Display: "ufw step2"},
		},
		RollbackCmds: []CommandSpec{
			{Program: "ufw", Args: []string{"undo1"}, Display: "ufw undo1"},
			{Program: "ufw", Args: []string{"undo2"}, Display: "ufw undo2"},
		},
	}

	t.Run("happy path and restore last", func(t *testing.T) {
		store := NewStore(t.TempDir())
		fake := sysexec.NewFake()
		fake.Set("", "ufw", "step1")
		fake.Set("", "ufw", "step2")
		fake.Set("", "ufw", "undo1")
		fake.Set("", "ufw", "undo2")

		snap, err := Apply(context.Background(), fake, store, plan)
		if err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if snap.Status != StatusApplied {
			t.Fatalf("got status %q, want %q", snap.Status, StatusApplied)
		}

		restored, err := Restore(context.Background(), fake, store, "last")
		if err != nil {
			t.Fatalf("Restore(last) error: %v", err)
		}
		if restored.ID != snap.ID || restored.Status != StatusRestored || restored.RestoredAt == nil {
			t.Fatalf("unexpected restored snapshot: %+v", restored)
		}
		if _, err := store.LatestApplied(); !errors.Is(err, ErrNoAppliedSnapshot) {
			t.Fatalf("expected ErrNoAppliedSnapshot after restore, got %v", err)
		}
	})

	t.Run("blocked when snapshot save fails", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatalf("write blocker: %v", err)
		}
		store := NewStore(blocker)
		fake := sysexec.NewFake()

		if _, err := Apply(context.Background(), fake, store, plan); err == nil {
			t.Fatalf("expected Apply error when store.Save fails")
		}
		if len(fake.Calls) != 0 {
			t.Fatalf("expected zero commands when snapshot save fails, got %v", fake.Calls)
		}
	})

	t.Run("mid-flight failure auto rollback", func(t *testing.T) {
		store := NewStore(t.TempDir())
		fake := sysexec.NewFake()
		fake.Set("", "ufw", "step1")
		fake.Responses[sysexec.Key("ufw", "step2")] = sysexec.Result{ExitCode: 1, Stderr: []byte("boom")}
		fake.Set("", "ufw", "undo2")
		fake.Set("", "ufw", "undo1")

		snap, err := Apply(context.Background(), fake, store, plan)
		if err == nil {
			t.Fatalf("expected Apply error on step2 failure")
		}
		if snap == nil || snap.Status != StatusRolledBackOnError {
			t.Fatalf("expected rolled_back_on_error snapshot, got %+v", snap)
		}
		loaded, lerr := store.Load(snap.ID)
		if lerr != nil {
			t.Fatalf("Load snapshot error: %v", lerr)
		}
		if loaded.Status != StatusRolledBackOnError || !strings.Contains(loaded.Error, "boom") {
			t.Fatalf("unexpected persisted snapshot: %+v", loaded)
		}

		wantOrder := []string{
			sysexec.Key("ufw", "step1"),
			sysexec.Key("ufw", "step2"),
			sysexec.Key("ufw", "undo2"),
			sysexec.Key("ufw", "undo1"),
		}
		if len(fake.Calls) != len(wantOrder) {
			t.Fatalf("got calls %v, want %v", fake.Calls, wantOrder)
		}
		for i, want := range wantOrder {
			if fake.Calls[i] != want {
				t.Fatalf("call[%d] = %q, want %q", i, fake.Calls[i], want)
			}
		}
	})
}
