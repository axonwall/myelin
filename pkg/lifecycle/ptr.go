package lifecycle

import "unsafe"

func bytePtrUintptr(p *byte) uintptr {
	return uintptr(unsafe.Pointer(p))
}
