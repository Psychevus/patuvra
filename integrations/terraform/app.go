package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_      resource.ResourceWithConfigure   = &appResource{}
	_      resource.ResourceWithImportState = &appResource{}
	_      resource.ResourceWithModifyPlan  = &appResource{}
	okName                                  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

type appResource struct{ c *client }

type appModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Compose  types.String `tfsdk:"compose"`
	Paas     types.String `tfsdk:"paas"`
	End      types.Bool   `tfsdk:"end_removed_environments"`
	Wait     types.Bool   `tfsdk:"wait"`
	Minutes  types.Int64  `tfsdk:"wait_minutes"`
	Base     types.String `tfsdk:"base"`
	Commit   types.String `tfsdk:"commit"`
	Releases types.Map    `tfsdk:"releases"`
}

func (m appModel) files() files {
	return files{Compose: m.Compose.ValueString(), Paas: m.Paas.ValueString()}
}

func (*appResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_app"
}

func (*appResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		Description: "An app, as the two files that it is in the server's state repository. A change is one signed commit and the deploy that follows. Destroying it takes the app out of Git and ends its " +
			"containers; its volumes, databases and backups stay on the server.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep, Description: "The name."},
			"name": schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Description: "The app's name: the same as `name` in paas.toml."},
			"compose": schema.StringAttribute{Required: true, Description: "The whole text of compose.yaml."},
			"paas":    schema.StringAttribute{Required: true, Description: "The whole text of paas.toml, with its environments."},
			"end_removed_environments": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				Description: "When an environment is in paas.toml no more, its containers go as well (its volumes stay). Else it goes on running."},
			"wait": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				Description: "An apply ends when every environment that changed serves the new release, and fails when one does not."},
			"wait_minutes": schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(15), Description: "How long, for each environment."},
			"base":         schema.StringAttribute{Computed: true, PlanModifiers: keep, Description: "Which text of both files this state is about: a change that somebody else made since is not written over."},
			"commit":       schema.StringAttribute{Computed: true, PlanModifiers: keep, Description: "The last commit that this resource made in the state repository."},
			"releases": schema.MapAttribute{Computed: true, ElementType: types.StringType, PlanModifiers: []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
				Description: "The release that serves in each environment."},
		},
	}
}

func (r *appResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if c, ok := req.ProviderData.(*client); ok {
		r.c = c
	}
}

func known(v ...types.String) bool {
	for _, x := range v {
		if x.IsUnknown() || x.IsNull() {
			return false
		}
	}
	return true
}

// ModifyPlan asks the server what it thinks of the change, so that what it refuses is an error of the plan and not of the apply.
func (r *appResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		if !req.State.Raw.IsNull() {
			var name types.String
			resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("name"), &name)...)
			resp.Diagnostics.AddWarning(name.ValueString()+" will be taken away", "It leaves Git and its containers end. Its volumes, databases and backups stay on the server: pctl destroy APP ENV --purge-volumes deletes volumes.")
		}
		return
	}
	var plan, state appModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	is := !req.State.Raw.IsNull()
	if is {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	is = is && plan.Name.Equal(state.Name) // another name is another app
	if is && plan.Compose.Equal(state.Compose) && plan.Paas.Equal(state.Paas) {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("base"), types.StringUnknown())...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("commit"), types.StringUnknown())...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("releases"), types.MapUnknown(types.StringType))...)
	if !known(plan.Name) {
		return
	}
	if !okName.MatchString(plan.Name.ValueString()) {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Not a name for an app", "Small letters, digits and dashes, at most 63.")
		return
	}
	if r.c == nil || !known(plan.Compose, plan.Paas) {
		return
	}
	rev, err := r.c.review(ctx, plan.Name.ValueString(), plan.files())
	if err != nil {
		resp.Diagnostics.AddError("The server did not review this change", err.Error())
		return
	}
	resp.Diagnostics.Append(judge(plan, rev, is, state.Base.ValueString())...)
}

func judge(plan appModel, rev review, is bool, base string) (out diag.Diagnostics) {
	name := plan.Name.ValueString()
	switch {
	case rev.Mode != "local-commit":
		out.AddError("This server does not change its state repository itself", "Its mode is "+rev.Mode+": the files of "+name+" are committed where that repository is, and signed there (docs/repositories.md).")
	case !is && !rev.New:
		out.AddError(name+" is on this server already", "Take it over first: import it with the id "+name+".")
	case is && base != rev.Base:
		out.AddError(name+" was changed by somebody else", "Refresh the state and plan again: what is in Git now would be written over.")
	}
	if !rev.Validation.OK {
		out.AddError("The server refuses the files of "+name, "  "+strings.Join(rev.Validation.Errors, "\n  "))
	}
	for _, x := range rev.Risks {
		if plan.End.ValueBool() && len(rev.Leaves) > 0 && strings.Contains(x.Text, "goes on running") {
			continue
		}
		out.AddWarning(name+": "+x.Level+" risk", x.Text)
	}
	if plan.End.ValueBool() && len(rev.Leaves) > 0 {
		out.AddWarning(name+": environments end", strings.Join(rev.Leaves, ", ")+": their containers go, their volumes stay.")
	}
	return out
}

func (r *appResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m appModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	m.Commit = types.StringNull()
	saved, diags := r.write(ctx, &m, newApp)
	if saved {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
	resp.Diagnostics.Append(diags...)
}

func (r *appResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m, was appModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &was)...)
	if resp.Diagnostics.HasError() {
		return
	}
	m.Commit = was.Commit
	saved, diags := r.write(ctx, &m, was.Base.ValueString())
	if saved {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
	resp.Diagnostics.Append(diags...)
}

// write commits both files and waits for the deploys. It is saved as soon as it is in Git, also when a deploy failed afterwards: the state says what is
// there, and the error says what is wrong with it.
func (r *appResource) write(ctx context.Context, m *appModel, base string) (saved bool, out diag.Diagnostics) {
	name := m.Name.ValueString()
	rev, err := r.c.review(ctx, name, m.files())
	if err != nil {
		out.AddError("The server did not review this change", err.Error())
		return false, out
	}
	if base != rev.Base {
		out.AddError(name+" was changed by somebody else", "Refresh the state and plan again: what is in Git now would be written over.")
		return false, out
	}
	var end []string
	if m.End.ValueBool() {
		end = rev.Leaves
	}
	did, err := r.c.apply(ctx, name, m.files(), base, end)
	if err != nil {
		out.AddError("The change of "+name+" was not made", err.Error())
		return false, out
	}
	m.ID, m.Base, m.Releases = m.Name, types.StringValue(did.Base), types.MapNull(types.StringType)
	if did.Commit != nil {
		m.Commit = types.StringValue(*did.Commit)
	}
	if err := r.c.read(ctx, name, did); err != nil {
		out.AddWarning("The server did not say that it read the commit", err.Error())
	}
	if m.Wait.ValueBool() {
		names := make([]string, 0, len(rev.Environments))
		for env, e := range rev.Environments {
			if e.Redeploys && (e.Enabled == nil || *e.Enabled) {
				names = append(names, env)
			}
		}
		sort.Strings(names)
		for _, env := range names {
			if err := r.c.deployed(ctx, name, env, did, time.Duration(m.Minutes.ValueInt64())*time.Minute); err != nil {
				out.AddError(fmt.Sprintf("%s is committed, and %s does not serve it", name, env), err.Error())
			}
		}
	}
	releases, err := r.releases(ctx, name)
	if err != nil {
		out.AddWarning("The releases of "+name+" are not known", err.Error())
	}
	m.Releases = releases
	return true, out
}

func (r *appResource) releases(ctx context.Context, name string) (types.Map, error) {
	all, err := r.c.environments(ctx)
	out := map[string]string{}
	for _, e := range all {
		if e.App == name {
			out[e.Env] = e.Release
		}
	}
	m, _ := types.MapValueFrom(ctx, types.StringType, out)
	return m, err
}

func (r *appResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m appModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	is, err := r.c.app(ctx, m.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("The server did not say what "+m.Name.ValueString()+" is", err.Error())
		return
	}
	if !is.Exists {
		resp.State.RemoveResource(ctx)
		return
	}
	m.ID, m.Compose, m.Paas, m.Base = m.Name, types.StringValue(is.Files.Compose), types.StringValue(is.Files.Paas), types.StringValue(is.Base)
	releases, err := r.releases(ctx, m.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("The server did not say what runs", err.Error())
		return
	}
	m.Releases = releases
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *appResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var name types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("name"), &name)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.remove(ctx, name.ValueString()); err != nil {
		resp.Diagnostics.AddError(name.ValueString()+" was not taken away", err.Error())
	}
}

func (*appResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	for at, v := range map[string]any{"id": req.ID, "name": req.ID, "end_removed_environments": false, "wait": true, "wait_minutes": int64(15)} {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(at), v)...)
	}
}
