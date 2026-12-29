package main

import (
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var provider = wf.ProviderID(mustGUID("{D62C0B90-1B22-4266-8C16-B5674DD4C4D5}"))
var sublayer = wf.SublayerID(mustGUID("{A417A90F-9C67-479F-88D8-3CC64FC8CE25}"))

func mustGUID(s string) windows.GUID {
	g, e := windows.GUIDFromString(s)
	if e != nil {
		panic(e)
	}
	return g
}

func ownRules(s *wf.Session) ([]*wf.Rule, error) {
	rules, err := s.Rules()
	if err != nil {
		return nil, err
	}
	var own []*wf.Rule
	for _, r := range rules {
		if r.Provider == provider && r.Sublayer == sublayer {
			own = append(own, r)
		}
	}
	return own, nil
}

func transact(begin, apply, commit func() error, abort func()) error {
	if err := begin(); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			abort()
		}
	}()
	if err := apply(); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func withGuardTransaction(change func(*wf.Session) error) error {
	s, err := wf.New(nil)
	if err != nil {
		return err
	}
	defer s.Close()
	// Pinned wf has no public transaction API. Refuse changes if its
	// native session handle representation changes.
	h := reflect.ValueOf(s).Elem().FieldByName("handle")
	if h.Kind() != reflect.Uintptr || h.Uint() == 0 {
		return errors.New("unsupported wf session")
	}
	handle := uintptr(h.Uint())
	dll := windows.NewLazySystemDLL("fwpuclnt.dll")
	call := func(name string, args ...uintptr) error {
		proc := dll.NewProc(name)
		if err := proc.Find(); err != nil {
			return err
		}
		status, _, _ := proc.Call(args...)
		if status != 0 {
			return syscall.Errno(status)
		}
		return nil
	}
	return transact(func() error { return call("FwpmTransactionBegin0", handle, 0) },
		func() error { return change(s) }, func() error { return call("FwpmTransactionCommit0", handle) },
		func() { _ = call("FwpmTransactionAbort0", handle) })
}

func removeGuard() error {
	return withGuardTransaction(clearRules)
}

func clearRules(s *wf.Session) error {
	rules, err := ownRules(s)
	if err != nil {
		return err
	}
	// Keep block rules until every permit is removed. Interrupted recovery stays closed.
	for _, action := range []wf.Action{wf.ActionPermit, wf.ActionBlock} {
		for _, r := range rules {
			if r.Action == action {
				if err = s.DeleteRule(r.ID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func installGuard(app string, remote netip.Addr, tcpPort, udpPort uint16, luid uint64) error {
	return withGuardTransaction(func(s *wf.Session) error { return replaceRules(s, app, remote, tcpPort, udpPort, luid) })
}

func replaceRules(s *wf.Session, app string, remote netip.Addr, tcpPort, udpPort uint16, luid uint64) error {
	// These stable IDs are only ever removed by explicit recovery/disconnect.
	providers, err := s.Providers()
	if err != nil {
		return err
	}
	found := false
	for _, p := range providers {
		if p.ID == provider {
			found = true
			if p.Name != "Myownvpn VPN" {
				return errors.New("foreign WFP provider")
			}
		}
	}
	if !found {
		if err = s.AddProvider(&wf.Provider{ID: provider, Name: "Myownvpn VPN", Persistent: true}); err != nil {
			return err
		}
	}
	layers, err := s.Sublayers(provider)
	if err != nil {
		return err
	}
	found = false
	for _, sl := range layers {
		if sl.ID == sublayer {
			found = true
		}
	}
	if !found {
		if err = s.AddSublayer(&wf.Sublayer{ID: sublayer, Provider: provider, Name: "Myownvpn VPN", Persistent: true, Weight: 0xfff0}); err != nil {
			return err
		}
	}
	old, err := ownRules(s)
	if err != nil {
		return err
	}
	appID, err := wf.AppID(app)
	if err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	dhcpApp, err := wf.AppID(filepath.Join(system, "svchost.exe"))
	if err != nil {
		return err
	}
	add := func(layer wf.LayerID, action wf.Action, weight uint64, conditions ...*wf.Match) error {
		id, e := windows.GenerateGUID()
		if e != nil {
			return e
		}
		return s.AddRule(&wf.Rule{ID: wf.RuleID(id), Provider: provider, Sublayer: sublayer, Layer: layer,
			Name: "Myownvpn VPN", Persistent: true, Action: action, Weight: weight, Conditions: conditions})
	}
	eq := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6} {
		// Default deny is installed first, and survives process crashes and reboot.
		if err = add(layer, wf.ActionBlock, 1); err != nil {
			return err
		}
		if err = add(layer, wf.ActionPermit, 20, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: uint32(wf.ConditionFlagIsLoopback)}); err != nil {
			return err
		}
		if err = add(layer, wf.ActionPermit, 20, eq(wf.FieldIPLocalInterface, luid)); err != nil {
			return err
		}
		v4 := layer == wf.LayerALEAuthConnectV4 || layer == wf.LayerALEAuthRecvAcceptV4
		if remote.Is4() == v4 {
			for proto, port := range map[uint8]uint16{6: tcpPort, 17: udpPort} {
				if err = add(layer, wf.ActionPermit, 20, eq(wf.FieldALEAppID, appID), eq(wf.FieldIPRemoteAddress, remote), eq(wf.FieldIPRemotePort, port), eq(wf.FieldIPProtocol, proto)); err != nil {
					return err
				}
			}
		}
		// Only link configuration is allowed outside the tunnel: DHCP, DHCPv6 and NDP.
		if v4 {
			lp, rp := uint16(68), uint16(67)
			if err = add(layer, wf.ActionPermit, 10, eq(wf.FieldALEAppID, dhcpApp), eq(wf.FieldIPProtocol, uint8(17)), eq(wf.FieldIPLocalPort, lp), eq(wf.FieldIPRemotePort, rp)); err != nil {
				return err
			}
		} else {
			if err = add(layer, wf.ActionPermit, 10, eq(wf.FieldALEAppID, dhcpApp), eq(wf.FieldIPProtocol, uint8(17)), eq(wf.FieldIPLocalPort, uint16(546)), eq(wf.FieldIPRemotePort, uint16(547))); err != nil {
				return err
			}
			for _, prefix := range []string{"fe80::/10", "ff02::/16"} {
				for _, typ := range []uint16{133, 134, 135, 136} {
					if err = add(layer, wf.ActionPermit, 10, eq(wf.FieldIPProtocol, uint8(58)), eq(wf.FieldIPLocalPort, typ), eq(wf.FieldIPRemoteAddress, netip.MustParsePrefix(prefix))); err != nil {
						return err
					}
				}
			}
		}
	}
	// Replacing a previous guard never opens a window without block rules.
	for _, r := range old {
		if err = s.DeleteRule(r.ID); err != nil {
			return err
		}
	}
	return nil
}
