package main

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	envAddress = "PATUVRA_ADDRESS"
	envKey     = "PATUVRA_API_KEY"
)

type hostProvider struct{}

type providerModel struct {
	Address   types.String `tfsdk:"address"`
	Key       types.String `tfsdk:"key"`
	AllowHTTP types.Bool   `tfsdk:"allow_http"`
}

func newProvider() provider.Provider { return &hostProvider{} }

func (*hostProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName, resp.Version = typeName, version
}

func (*hostProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Apps of one server, through its versioned API.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{Optional: true, Description: "Where Bridge is, such as https://bridge.example.org, or http://127.0.0.1:7070 through an SSH tunnel. Else " + envAddress + "."},
			"key": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "A key of `pctl api-key add NAME --role admin` (read is enough for the data sources). Better in " + envKey + " than in a file."},
			"allow_http": schema.BoolAttribute{Optional: true, Description: "Sends the key over http to an address that is not this computer: inside a VPN that encrypts."},
		},
	}
}

func (*hostProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if m.Address.IsUnknown() || m.Key.IsUnknown() {
		resp.Diagnostics.AddError("The server is not known yet", "address and key have to be known before the plan: they cannot come from a resource of the same run.")
		return
	}
	address, key := m.Address.ValueString(), m.Key.ValueString()
	if address == "" {
		address = os.Getenv(envAddress)
	}
	if key == "" {
		key = os.Getenv(envKey)
	}
	if address == "" {
		resp.Diagnostics.AddAttributeError(path.Root("address"), "No address", "Set address, or "+envAddress+".")
	}
	if key == "" {
		resp.Diagnostics.AddAttributeError(path.Root("key"), "No key", "Set "+envKey+" to a key of: sudo pctl api-key add NAME --role admin")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := newClient(address, key, m.AllowHTTP.ValueBool())
	if err != nil {
		resp.Diagnostics.AddError("This server cannot be asked", err.Error())
		return
	}
	resp.ResourceData, resp.DataSourceData = c, c
}

func (*hostProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{func() resource.Resource { return &appResource{} }}
}

func (*hostProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{func() datasource.DataSource { return &serverData{} }, func() datasource.DataSource { return &environmentsData{} }}
}
