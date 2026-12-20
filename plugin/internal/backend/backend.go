// Package backend 實作 Open Secret Vault 的 secrets engine。
//
// 外掛只處理不透明的 Envelope，永遠不接觸金鑰或明文（見 docs/adr/0001）。
package backend

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Version 是外掛版本，由建置時 -ldflags 覆蓋。
var Version = "0.0.0-dev"

type osvBackend struct {
	*framework.Backend
	locks vaultLocks
}

// Factory 建立並設定 backend。
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend() *osvBackend {
	b := &osvBackend{}
	b.Backend = &framework.Backend{
		BackendType: logical.TypeLogical,
		Help:        "Open Secret Vault：端到端加密的密碼庫。伺服器只保存密文。",
		Paths: []*framework.Path{
			b.pathStatus(),
			b.pathAccounts(),
			b.pathVaultList(),
			b.pathVault(),
			b.pathItemList(),
			b.pathItem(),
			b.pathItemVersions(),
		},
	}
	return b
}

func (b *osvBackend) pathStatus() *framework.Path {
	return &framework.Path{
		Pattern:      "status",
		HelpSynopsis: "回報外掛版本，用於健康檢查。",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: func(context.Context, *logical.Request, *framework.FieldData) (*logical.Response, error) {
					return &logical.Response{Data: map[string]interface{}{"version": Version}}, nil
				},
			},
		},
	}
}
