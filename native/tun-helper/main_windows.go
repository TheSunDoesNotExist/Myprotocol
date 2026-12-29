// Only this small helper is elevated. TLS, protocol parsing and access keys stay
// in the unprivileged GUI. The helper never connects to the Internet.
package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

//go:embed network.ps1
var networkScript string

type offer struct {
	Version int      `json:"version"`
	IPv4    string   `json:"ipv4"`
	IPv6    string   `json:"ipv6"`
	DNS     []string `json:"dns"`
	MTU     int      `json:"mtu"`
}
type command struct {
	Action  string `json:"action"`
	Server  string `json:"server,omitempty"`
	Port    uint16 `json:"port,omitempty"`
	UDPPort uint16 `json:"udp_port,omitempty"`
	Offer   *offer `json:"offer,omitempty"`
}
type wire struct {
	net.Conn
	mu sync.Mutex
}

func (w *wire) send(kind byte, data []byte) error {
	if len(data) > 16384 {
		return errors.New("oversized IPC message")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.SetWriteDeadline(time.Now().Add(5 * time.Second))
	frame := make([]byte, len(data)+5)
	binary.BigEndian.PutUint32(frame, uint32(len(data)+1))
	frame[4] = kind
	copy(frame[5:], data)
	for len(frame) > 0 {
		n, e := w.Write(frame)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
func (w *wire) status(stage, reason string) error {
	data, _ := json.Marshal(map[string]string{"stage": stage, "reason": reason})
	return w.send(1, data)
}
func (w *wire) read() (byte, []byte, error) {
	var length [4]byte
	if _, e := io.ReadFull(w, length[:]); e != nil {
		return 0, nil, e
	}
	n := binary.BigEndian.Uint32(length[:])
	if n < 2 || n > 16385 {
		return 0, nil, errors.New("invalid IPC length")
	}
	data := make([]byte, n)
	_, e := io.ReadFull(w, data)
	return data[0], data[1:], e
}
func decode(data []byte, c *command) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(c); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func publicIP(value string) (netip.Addr, error) {
	ip, e := netip.ParseAddr(value)
	if e != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return netip.Addr{}, errors.New("public IP required")
	}
	return ip, nil
}
func (o *offer) validate() error {
	if o == nil || o.Version != 1 || o.MTU != 1280 || len(o.DNS) < 1 || len(o.DNS) > 3 {
		return errors.New("invalid offer")
	}
	v4, e := netip.ParseAddr(o.IPv4)
	if e != nil || !v4.Is4() || !v4.IsPrivate() {
		return errors.New("invalid lease")
	}
	v6, e := netip.ParseAddr(o.IPv6)
	if e != nil || !v6.Is6() || v6.Is4In6() || !v6.IsPrivate() {
		return errors.New("invalid lease")
	}
	for _, dns := range o.DNS {
		if _, e = publicIP(dns); e != nil {
			return e
		}
	}
	return nil
}
func validPacket(packet []byte, o *offer, fromClient bool) bool {
	if o == nil || len(packet) < 20 || len(packet) > 1280 {
		return false
	}
	var source, dest netip.Addr
	switch packet[0] >> 4 {
	case 4:
		if packet[0] != 0x45 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return false
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		dest = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 || int(binary.BigEndian.Uint16(packet[4:6]))+40 != len(packet) {
			return false
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		dest = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return false
	}
	own := dest
	if fromClient {
		own = source
	}
	return own.String() == o.IPv4 || own.String() == o.IPv6
}
func secureDirectory() (string, error) {
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if e != nil {
		return "", e
	}
	path := filepath.Join(root, "MyownvpnTun")
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return "", e
	}
	sd, e := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if e != nil {
		return "", e
	}
	e = windows.CreateDirectory(p, &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd})
	if e != nil && e != windows.ERROR_ALREADY_EXISTS {
		return "", e
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", errors.New("unsafe state directory")
	}
	actual, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return "", e
	}
	owner, _, e := actual.Owner()
	if e != nil || (!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return "", errors.New("unsafe state owner")
	}
	acl, _, e := actual.DACL()
	if e != nil || acl == nil {
		return "", errors.New("unsafe state permissions")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e = windows.GetAce(acl, i, &ace); e != nil {
			return "", e
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return "", errors.New("unsafe state ACL")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !sid.IsWellKnown(windows.WinLocalSystemSid) {
			return "", errors.New("unsafe state ACL")
		}
	}
	// Reject reparse points for both journal names before an elevated write.
	for _, name := range []string{"network.json", "network.json.tmp"} {
		p, _ := windows.UTF16PtrFromString(filepath.Join(path, name))
		a, err := windows.GetFileAttributes(p)
		if err == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", errors.New("unsafe journal")
		}
	}
	return path, nil
}
func network(action, directory, server string, o *offer) error {
	system, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	win, e := windows.GetWindowsDirectory()
	if e != nil {
		return e
	}
	script := utf16.Encode([]rune(networkScript))
	raw := make([]byte, len(script)*2)
	for i, v := range script {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	// No user-controlled executable/module search path in this privileged process.
	cmd.Env = []string{"SystemRoot=" + win, "WINDIR=" + win, "PATH=" + system, "PSModulePath=" + filepath.Join(system, "WindowsPowerShell", "v1.0", "Modules"), "TEMP=" + filepath.Join(win, "Temp"), "TMP=" + filepath.Join(win, "Temp")}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	input, _ := json.Marshal(map[string]any{"action": action, "directory": directory, "server": server, "offer": o})
	cmd.Stdin = bytes.NewReader(input)
	output, e := cmd.CombinedOutput()
	if e != nil {
		for _, reason := range []string{"nested_vpn_unsupported", "no_underlay_route", "address_conflict", "recovery_required"} {
			if bytes.Contains(output, []byte(reason)) {
				return errors.New(reason)
			}
		}
		return errors.New("network_" + action + "_failed")
	}
	return nil
}
func runHelper(pipe string, pid uint32) error {
	process, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if e = windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); e != nil {
		return e
	}
	user, e := token.GetTokenUser()
	token.Close()
	if e != nil {
		return e
	}
	var path [32768]uint16
	size := uint32(len(path))
	if e = windows.QueryFullProcessImageName(process, 0, &path[0], &size); e != nil {
		return e
	}
	app := windows.UTF16ToString(path[:size])
	directory, e := secureDirectory()
	if e != nil {
		return e
	}
	listener, e := winio.ListenPipe(`\\.\pipe\MyownvpnTun-`+pipe, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")", InputBufferSize: 65536, OutputBufferSize: 65536})
	if e != nil {
		return e
	}
	defer listener.Close()
	timer := time.AfterFunc(60*time.Second, func() { listener.Close() })
	defer timer.Stop()
	conn, e := listener.Accept()
	if e != nil {
		return e
	}
	defer conn.Close()
	timer.Stop()
	listener.Close()
	raw, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("pipe handle unavailable")
	}
	var client uint32
	if e = windows.GetNamedPipeClientProcessId(windows.Handle(raw.Fd()), &client); e != nil || client != pid {
		return errors.New("IPC client mismatch")
	}
	w := &wire{Conn: conn}
	go func() { windows.WaitForSingleObject(process, windows.INFINITE); conn.Close() }()
	if e = w.status("helper_ready", ""); e != nil {
		return e
	}
	var tun *tunDevice
	var lease *offer
	defer func() {
		if tun != nil {
			tun.Close()
		}
	}()
	prepared, active := false, false
	for {
		kind, data, err := w.read()
		if err != nil {
			return err
		} // EOF deliberately leaves persistent protection in place.
		if kind == 2 {
			if !active || !validPacket(data, lease, false) {
				return errors.New("invalid IPC packet")
			}
			if e = tun.write(data); e != nil {
				return e
			}
			continue
		}
		if kind != 1 {
			return errors.New("invalid IPC kind")
		}
		var c command
		if e = decode(data, &c); e != nil {
			return e
		}
		stage := "vpn_" + c.Action
		switch c.Action {
		case "recover", "stop":
			if e = network("cleanup", directory, "", nil); e == nil {
				e = removeGuard()
			}
			if e == nil {
				w.status("restored", "")
				return nil
			}
		case "prepare":
			if prepared {
				return errors.New("already prepared")
			}
			var remote netip.Addr
			remote, e = publicIP(c.Server)
			if e == nil && (c.Port == 0 || c.UDPPort == 0) {
				e = errors.New("invalid port")
			}
			if e == nil {
				e = network("cleanup", directory, "", nil)
			}
			if e == nil {
				tun, e = openTun()
			}
			if e == nil {
				e = network("prepare", directory, c.Server, nil)
			}
			if e == nil {
				e = installGuard(app, remote, c.Port, c.UDPPort, tun.luid)
			}
			if e == nil {
				prepared = true
				e = w.status("protected", "")
			}
		case "activate":
			if !prepared || active {
				return errors.New("invalid activation state")
			}
			e = c.Offer.validate()
			if e == nil {
				e = network("activate", directory, "", c.Offer)
			}
			if e == nil {
				lease = c.Offer
				active = true
				e = w.status("vpn_ready", "")
				tun.readPackets(func(kind byte, p []byte) error {
					if !validPacket(p, lease, true) {
						return nil
					}
					return w.send(kind, p)
				}, func() { conn.Close() })
			}
		default:
			return errors.New("invalid action")
		}
		if e != nil {
			reason := "setup_failed"
			for _, r := range []string{"nested_vpn_unsupported", "no_underlay_route", "address_conflict", "recovery_required", "network_prepare_failed", "network_activate_failed", "network_cleanup_failed"} {
				if e.Error() == r {
					reason = r
				}
			}
			w.status(stage, reason)
			return e
		}
	}
}
func main() {
	pipe := flag.String("pipe", "", "local pipe nonce")
	pid := flag.Uint("pid", 0, "GUI process ID")
	check := flag.Bool("check", false, "read-only build information")
	flag.Parse()
	if *check {
		fmt.Println(`{"ipc_version":1,"driver_sha256":"` + wintunSHA + `"}`)
		return
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(*pipe) || *pid == 0 || uint64(*pid) > 0xffffffff || len(flag.Args()) != 0 {
		os.Exit(2)
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if e != nil {
		os.Exit(1)
	}
	name, _ := windows.UTF16PtrFromString(`Global\MyownvpnTun-9D737E89-15D2-4F91-A511-068D704C861D`)
	mutex, e := windows.CreateMutex(&windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, false, name)
	if e != nil {
		os.Exit(3)
	}
	defer windows.CloseHandle(mutex)
	if e = runHelper(*pipe, uint32(*pid)); e != nil { // No raw exception text, packets or commands go into logs.
		if !strings.Contains(e.Error(), "closed") {
			os.Stderr.WriteString("Myownvpn VPN helper stopped; recovery may be required.\n")
		}
		os.Exit(1)
	}
}
