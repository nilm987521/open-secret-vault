package backend

import (
	"context"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"net/http"
	"sync"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const idPattern = "[0-9a-f]{32}" // 由客戶端產生的 128-bit 隨機 ID，十六進位小寫

// 寫入需要「讀取目前版本再比對再寫入」，以 vault 為單位序列化，避免兩個寫入同時通過檢查。
type vaultLocks [64]sync.Mutex

func (l *vaultLocks) lock(vaultID string) func() {
	h := fnv.New32a()
	h.Write([]byte(vaultID))
	m := &l[h.Sum32()%uint32(len(l))]
	m.Lock()
	return m.Unlock
}

func conflict(format string, a ...interface{}) error {
	return logical.CodedError(http.StatusConflict, fmt.Sprintf(format, a...))
}

func notFound(what string) error {
	return logical.CodedError(http.StatusNotFound, what+" not found")
}

func badRequest(msg string) (*logical.Response, error) {
	return logical.ErrorResponse(msg), logical.ErrInvalidRequest
}

// decodeB64 解出 base64 欄位，長度限制為 (0, max]。
func decodeB64(d *framework.FieldData, name string, max int) ([]byte, error) {
	raw, ok := d.GetOk(name)
	if !ok || raw.(string) == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	v, err := base64.StdEncoding.DecodeString(raw.(string))
	if err != nil {
		return nil, fmt.Errorf("%s must be base64", name)
	}
	if len(v) == 0 || len(v) > max {
		return nil, fmt.Errorf("%s has invalid size", name)
	}
	return v, nil
}

func putJSON(ctx context.Context, s logical.Storage, key string, v interface{}) error {
	e, err := logical.StorageEntryJSON(key, v)
	if err != nil {
		return err
	}
	return s.Put(ctx, e)
}

func getJSON(ctx context.Context, s logical.Storage, key string, v interface{}) (bool, error) {
	e, err := s.Get(ctx, key)
	if err != nil || e == nil {
		return false, err
	}
	return true, e.DecodeJSON(v)
}
