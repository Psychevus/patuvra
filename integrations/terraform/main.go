// The Terraform and OpenTofu provider (docs/terraform.md): apps of one server as resources, through its versioned API (docs/api-v1.md).
//
// It adds no second description of an app. A resource holds the two files that the app is in Git, the server's own validator speaks at plan time, and
// what is applied is the signed commit that a person would make.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

// typeName is the provider's name in a configuration; the one place that says it.
const typeName = "patuvra"

// version is set by the build: -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	debug := flag.Bool("debug", false, "for a debugger: serve until interrupted")
	flag.Parse()
	err := providerserver.Serve(context.Background(), newProvider, providerserver.ServeOpts{
		Address: "registry.terraform.io/psychevus/" + typeName,
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
