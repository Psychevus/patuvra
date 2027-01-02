# Terraform and OpenTofu

A provider for people who keep their servers in Terraform or OpenTofu already. It uses the [versioned API](api-v1.md) with a key, and an app stays what it is: the two files
`compose.yaml` and `paas.toml` in the server's state repository. The provider hands them over as they are; it has no words of its own for ports, memory or environments.

```hcl
terraform {
  required_providers {
    patuvra = { source = "psychevus/patuvra" }
  }
}

provider "patuvra" {
  address = "https://bridge.example.org"          # or PATUVRA_ADDRESS. Through SSH: http://127.0.0.1:7070
}                                                 # the key: PATUVRA_API_KEY

resource "patuvra_app" "shop" {
  name    = "shop"
  compose = file("${path.module}/shop/compose.yaml")
  paas    = templatefile("${path.module}/shop/paas.toml", { host = "shop.example.org" })
}

data "patuvra_environments" "shop" {
  app        = patuvra_app.shop.name
  depends_on = [patuvra_app.shop]
}
```

```bash
export PATUVRA_API_KEY=$(ssh you@server sudo pctl api-key add terraform --role admin | head -1)
tofu plan && tofu apply
```

## Get it
It is not in a registry yet, so you build it (Go 1.25 or later) and tell the program where it is:

```bash
cd integrations/terraform && go build -trimpath -o ~/terraform-providers/terraform-provider-patuvra .
cat >> ~/.tofurc <<'RC'                           # Terraform: ~/.terraformrc
provider_installation {
  dev_overrides { "psychevus/patuvra" = "/home/user/terraform-providers" }
  direct {}
}
RC
```

## What each step does
| | |
|---|---|
| `plan` | asks the server to review both files. What its validator refuses is an error of the plan; what is risky is a warning. Nothing is written |
| `apply` | one signed commit on the server, then it waits until every environment that changed serves the new release. A deploy that fails is a failed apply with the reason that `pctl explain` gives. The release before it goes on serving |
| a change by somebody else | shows in the next plan. An apply whose plan did not know of it is refused: nothing is written over |
| `destroy` | the app leaves Git and its containers end. **Its volumes, databases and backups stay**, and an app of that name that comes later finds its volumes again. To delete them: `pctl destroy APP ENV --purge-volumes` |
| `import` | `tofu import patuvra_app.shop shop` takes over an app that is there |

## The resource
| `patuvra_app` | |
|---|---|
| `name` | the app's name, as in `paas.toml`. Another name is another app |
| `compose`, `paas` | the whole text of the two files |
| `end_removed_environments` | `false`: an environment that is in `paas.toml` no more goes on running, and the plan says so. `true`: its containers go, its volumes stay |
| `wait`, `wait_minutes` | `true` and `15`: how long an apply waits for each environment |
| `commit`, `releases`, `base` | read only: the last commit made here, the release in each environment, and which text this state is about |

Data sources: `patuvra_server` (`version`, `domain`, `mode`) and `patuvra_environments` (`environments`: `app`, `env`, `release`, `health`, `hosts`, `containers`; with `app` only that
app's). A key with the role read is enough for them.

## Know before you use it
* **The server has to sign its own state repository** (`mode` is `local-commit`). With a repository at GitHub, commit the files there: that is already a description in code.
* **An app that the server builds itself** (`[autodeploy] build = "server"`) gets a new image in its `compose.yaml` with every push. Leave that to it:
  `lifecycle { ignore_changes = [compose] }`.
* **Secrets do not go through here,** so none are in Terraform's state. `pctl secrets set APP ENV` seals them on the server; the plan says when one that the files name is missing.
* The key is an admin's and lies where your plans run. Give it as few days as you can, and one key for each place: `pctl api-key list` says when each was used.
* Moving a server, its databases, its domain and its backups are not resources. They are few and lasting, and each has a command that checks what it does.
