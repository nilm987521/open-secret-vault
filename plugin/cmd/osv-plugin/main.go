// osv-plugin 是 Open Secret Vault 的 OpenBao secrets engine 外掛。
package main

import (
	"os"

	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/plugin"

	"github.com/nilm987521/open-secret-vault/plugin/internal/backend"
)

func main() {
	meta := &api.PluginAPIClientMeta{}
	flags := meta.FlagSet()
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}

	if err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: backend.Factory,
		TLSProviderFunc:    api.VaultPluginTLSProvider(meta.GetTLSConfig()),
	}); err != nil {
		os.Stderr.WriteString("osv-plugin: " + err.Error() + "\n")
		os.Exit(1)
	}
}
