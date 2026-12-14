//go:build wasm

package main

import (
	ocsfcloudtrail "github.com/conduitio/conduit-processor-ocsf-cloudtrail"
	sdk "github.com/conduitio/conduit-processor-sdk"
)

func main() {
	sdk.Run(ocsfcloudtrail.NewProcessor())
}
