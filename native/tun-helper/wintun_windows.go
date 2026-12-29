package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const wintunSHA = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

var adapterGUID = mustGUID("{9D737E89-15D2-4F91-A511-068D704C861D}")

type tunDevice struct {
	dll                                                 *windows.DLL
	adapter, session                                    uintptr
	luid                                                uint64
	receive, release, allocate, send, event, end, close *windows.Proc
	done                                                chan struct{}
	wg                                                  sync.WaitGroup
}

func openTun() (*tunDevice, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	wide, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Hold a read-only sharing handle from verification through LoadLibraryEx.
	// This prevents a local file replacement between the hash and elevated load.
	handle, err := windows.CreateFile(wide, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, io.LimitReader(file, 8<<20)); err != nil {
		return nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != wintunSHA {
		return nil, errors.New("driver hash mismatch")
	}
	module, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, err
	}
	dll := &windows.DLL{Name: path, Handle: module}
	t := &tunDevice{dll: dll, done: make(chan struct{})}
	proc := func(name string) *windows.Proc {
		p, e := dll.FindProc(name)
		if e != nil {
			panic(e)
		}
		return p
	}
	create := proc("WintunCreateAdapter")
	t.close = proc("WintunCloseAdapter")
	t.end = proc("WintunEndSession")
	t.receive = proc("WintunReceivePacket")
	t.release = proc("WintunReleaseReceivePacket")
	t.allocate = proc("WintunAllocateSendPacket")
	t.send = proc("WintunSendPacket")
	t.event = proc("WintunGetReadWaitEvent")
	name, _ := windows.UTF16PtrFromString("Myownvpn")
	kind, _ := windows.UTF16PtrFromString("Myownvpn")
	t.adapter, _, err = create.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(kind)), uintptr(unsafe.Pointer(&adapterGUID)))
	if t.adapter == 0 {
		dll.Release()
		return nil, err
	}
	proc("WintunGetAdapterLUID").Call(t.adapter, uintptr(unsafe.Pointer(&t.luid)))
	t.session, _, err = proc("WintunStartSession").Call(t.adapter, 0x400000)
	if t.session == 0 {
		t.close.Call(t.adapter)
		dll.Release()
		return nil, err
	}
	return t, nil
}
func (t *tunDevice) readPackets(send func(byte, []byte) error, stop func()) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		event, _, _ := t.event.Call(t.session)
		for {
			select {
			case <-t.done:
				return
			default:
			}
			var size uint32
			packet, _, err := t.receive.Call(t.session, uintptr(unsafe.Pointer(&size)))
			if packet == 0 {
				if err == windows.ERROR_NO_MORE_ITEMS {
					windows.WaitForSingleObject(windows.Handle(event), 100)
					continue
				}
				stop()
				return
			}
			var data []byte
			if size >= 20 && size <= 1280 {
				// Wintun owns this non-Go memory until ReleaseReceivePacket below.
				data = append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(packet)), int(size))...)
			}
			t.release.Call(t.session, packet)
			if data != nil {
				if err := send(2, data); err != nil {
					stop()
					return
				}
			}
		}
	}()
}
func (t *tunDevice) write(packet []byte) error {
	if len(packet) < 20 || len(packet) > 1280 {
		return errors.New("invalid packet")
	}
	p, _, err := t.allocate.Call(t.session, uintptr(len(packet)))
	if p == 0 {
		if err == windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
		return err
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(packet)), packet)
	t.send.Call(t.session, p)
	return nil
}
func (t *tunDevice) Close() {
	close(t.done)
	t.wg.Wait()
	t.end.Call(t.session)
	t.close.Call(t.adapter)
	t.dll.Release()
}
