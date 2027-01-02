package main

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type serverData struct{ c *client }

type serverModel struct {
	API      types.String `tfsdk:"api"`
	Version  types.String `tfsdk:"version"`
	Instance types.String `tfsdk:"instance"`
	Domain   types.String `tfsdk:"domain"`
	Mode     types.String `tfsdk:"mode"`
}

func (*serverData) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_server"
}

func (*serverData) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: "The server that the provider asks.", Attributes: map[string]schema.Attribute{
		"api":      schema.StringAttribute{Computed: true, Description: "The version of its API."},
		"version":  schema.StringAttribute{Computed: true, Description: "The version that is installed."},
		"instance": schema.StringAttribute{Computed: true, Description: "Its name."},
		"domain":   schema.StringAttribute{Computed: true, Description: "The domain below which its apps have their names."},
		"mode":     schema.StringAttribute{Computed: true, Description: "`local-commit`: this provider can change apps. Else their files are committed elsewhere."},
	}}
}

func (d *serverData) Configure(_ context.Context, req datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	if c, ok := req.ProviderData.(*client); ok {
		d.c = c
	}
}

func (d *serverData) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	s, err := d.c.server(ctx)
	if err != nil {
		resp.Diagnostics.AddError("The server did not answer", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &serverModel{types.StringValue(s.API), types.StringValue(s.Version), types.StringValue(s.Instance), types.StringValue(s.Domain), types.StringValue(s.Mode)})...)
}

type environmentsData struct{ c *client }

type environmentsModel struct {
	App          types.String       `tfsdk:"app"`
	Environments []environmentModel `tfsdk:"environments"`
}

type environmentModel struct {
	App        types.String   `tfsdk:"app"`
	Env        types.String   `tfsdk:"env"`
	Release    types.String   `tfsdk:"release"`
	Health     types.String   `tfsdk:"health"`
	Hosts      []types.String `tfsdk:"hosts"`
	Containers types.Int64    `tfsdk:"containers"`
}

func (*environmentsData) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_environments"
}

func (*environmentsData) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: "What serves on this server now.", Attributes: map[string]schema.Attribute{
		"app": schema.StringAttribute{Optional: true, Description: "Only this app's."},
		"environments": schema.ListNestedAttribute{Computed: true, Description: "One for each environment.", NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"app":        schema.StringAttribute{Computed: true, Description: "The app."},
			"env":        schema.StringAttribute{Computed: true, Description: "The environment."},
			"release":    schema.StringAttribute{Computed: true, Description: "The release that serves."},
			"health":     schema.StringAttribute{Computed: true, Description: "healthy, starting, unhealthy, down or unknown."},
			"hosts":      schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "Its public names."},
			"containers": schema.Int64Attribute{Computed: true, Description: "How many containers it has."},
		}}},
	}}
}

func (d *environmentsData) Configure(_ context.Context, req datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	if c, ok := req.ProviderData.(*client); ok {
		d.c = c
	}
}

func (d *environmentsData) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m environmentsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	all, err := d.c.environments(ctx)
	if err != nil {
		resp.Diagnostics.AddError("The server did not say what runs", err.Error())
		return
	}
	m.Environments = []environmentModel{}
	for _, e := range all {
		if !m.App.IsNull() && e.App != m.App.ValueString() {
			continue
		}
		hosts := make([]types.String, 0, len(e.Hosts))
		for _, h := range e.Hosts {
			hosts = append(hosts, types.StringValue(h))
		}
		m.Environments = append(m.Environments, environmentModel{types.StringValue(e.App), types.StringValue(e.Env), types.StringValue(e.Release), types.StringValue(e.Health), hosts, types.Int64Value(e.Containers)})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
