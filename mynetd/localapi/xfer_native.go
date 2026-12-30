//go:build mynet_xfer && cgo

package localapi

/*
#cgo LDFLAGS: -lxfer_ffi
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation -liconv
#cgo linux,!android LDFLAGS: -ldl -lm -lpthread
#cgo android LDFLAGS: -ldl -lm -llog
#cgo windows LDFLAGS: -lws2_32 -luserenv -lbcrypt -lntdll -ladvapi32 -lkernel32 -lcrypt32 -lsecur32 -liphlpapi
#include <stdlib.h>
void *mynet_xfer_new(void);
char *mynet_xfer_call(void *,const char *);
void mynet_xfer_free(char *);
void mynet_xfer_close(void *);
*/
import "C"
import (
	"encoding/json"
	"errors"
	"unsafe"
)

type xferNative struct{ ptr unsafe.Pointer }

// Calls must hold the owning service lock. Rust retains no Go memory.
func (n *xferNative) call(request any, result any) error {
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if n.ptr == nil {
		n.ptr = C.mynet_xfer_new()
	}
	input := C.CString(string(data))
	defer C.free(unsafe.Pointer(input))
	output := C.mynet_xfer_call(n.ptr, input)
	if output == nil {
		return errors.New("传输引擎拒绝操作，请检查组网、文件或票据状态")
	}
	defer C.mynet_xfer_free(output)
	if result == nil {
		return nil
	}
	return json.Unmarshal([]byte(C.GoString(output)), result)
}
func (n *xferNative) close() {
	if n.ptr != nil {
		C.mynet_xfer_close(n.ptr)
		n.ptr = nil
	}
}
