package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/chainguard-dev/clog"
	"github.com/invopop/jsonschema"

	"chainguard.dev/apko/pkg/build/types"
)

var (
	outputFlag = flag.String("o", "", "output path")
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	flag.Parse()

	if *outputFlag == "" {
		clog.FatalContext(ctx, "output path is required")
	}

	r := new(jsonschema.Reflector)
	if err := r.AddGoComments("chainguard.dev/apko/pkg/build", "../../pkg/build/types"); err != nil {
		clog.FatalContext(ctx, err.Error())
	}
	schema := r.Reflect(types.ImageConfiguration{})

	b := new(bytes.Buffer)
	enc := json.NewEncoder(b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(schema); err != nil {
		clog.FatalContext(ctx, err.Error())
	}
	//nolint:gosec  // gosec wants us to use 0600, but making this globally readable is preferred.
	if err := os.WriteFile(*outputFlag, b.Bytes(), 0644); err != nil {
		clog.FatalContext(ctx, err.Error())
	}
}
