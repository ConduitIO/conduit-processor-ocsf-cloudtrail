// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ocsfcloudtrail

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conduitio/conduit-commons/config"
	"github.com/conduitio/conduit-commons/opencdc"
	opencdcv1 "github.com/conduitio/conduit-commons/proto/opencdc/v1"
	opencdcv2 "github.com/conduitio/conduit-commons/proto/opencdc/v2"
	"github.com/conduitio/conduit-commons/schema"
	ocsfvalidate "github.com/conduitio/conduit-processor-ocsf-validate"
	sdk "github.com/conduitio/conduit-processor-sdk"
	"github.com/conduitio/conduit-processor-sdk/pprocutils"
	sdkschema "github.com/conduitio/conduit-processor-sdk/schema"
)

// recordingService wraps the in-memory schema service and records every
// schema created, to prove the processor creates none.
type recordingService struct {
	pprocutils.SchemaService
	created []string
}

func (r *recordingService) CreateSchema(ctx context.Context, req pprocutils.CreateSchemaRequest) (pprocutils.CreateSchemaResponse, error) {
	r.created = append(r.created, req.Subject)
	return r.SchemaService.CreateSchema(ctx, req)
}

// withMiddleware wraps a processor the way sdk.Run does in WASM.
func withMiddleware(t *testing.T, p sdk.Processor, version string) sdk.Processor {
	t.Helper()
	wrapped := sdk.ProcessorWithMiddleware(p, sdk.DefaultProcessorMiddleware(p.MiddlewareOptions()...)...)
	if err := wrapped.Configure(context.Background(), config.Config{"version": version}); err != nil {
		t.Fatal(err)
	}
	return wrapped
}

func samplePayload(t *testing.T, name string) opencdc.RawData {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "samples", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func s3Record(payload opencdc.Data) opencdc.Record {
	return opencdc.Record{
		Position: opencdc.Position("pos"), Operation: opencdc.OperationCreate,
		Key:      opencdc.RawData("AWSLogs/123/CloudTrail/us-east-1/2023/07/10/x.json.gz#3"),
		Metadata: opencdc.Metadata{"s3.key": "AWSLogs/..."}, Payload: opencdc.Change{After: payload},
	}
}

func samples(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "samples", "*.json"))
	if err != nil || len(files) != 15 {
		t.Fatalf("want 15 samples, %d, %v", len(files), err)
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	return out
}

// TestPipeline_ThroughOCSFValidate runs every sample through this processor
// and then the ocsf-validate processor, both wrapped in the SDK's default
// middleware as in a pipeline, for both versions. Every record must pass, and
// no schema may be attached or registered on the way.
func TestPipeline_ThroughOCSFValidate(t *testing.T) {
	rec := &recordingService{SchemaService: sdkschema.NewInMemoryService()}
	prev := sdkschema.SchemaService
	sdkschema.SchemaService = rec
	t.Cleanup(func() { sdkschema.SchemaService = prev })

	for _, v := range []string{"1.3.0", "1.10.0"} {
		pack := withMiddleware(t, NewProcessor(), v)
		validate := withMiddleware(t, ocsfvalidate.NewProcessor(), v)
		for _, name := range samples(t) {
			out := pack.Process(context.Background(), []opencdc.Record{s3Record(samplePayload(t, name))})
			r, ok := out[0].(sdk.SingleRecord)
			if !ok {
				t.Fatalf("%s %s: %v", v, name, out[0])
			}
			if _, ok := r.Payload.After.(opencdc.StructuredData); !ok {
				t.Fatalf("%s %s: payload is %T, want structured (not schema-encoded)", v, name, r.Payload.After)
			}
			for _, k := range []string{
				opencdc.MetadataPayloadSchemaSubject, opencdc.MetadataPayloadSchemaVersion,
				opencdc.MetadataKeySchemaSubject, opencdc.MetadataKeySchemaVersion,
			} {
				if _, has := r.Metadata[k]; has {
					t.Fatalf("%s %s: output carries %s", v, name, k)
				}
			}
			if string(r.Key.Bytes()) != "AWSLogs/123/CloudTrail/us-east-1/2023/07/10/x.json.gz#3" || r.Metadata["s3.key"] == "" {
				t.Fatalf("%s %s: key or metadata changed", v, name)
			}
			res := validate.Process(context.Background(), []opencdc.Record{opencdc.Record(r)})
			if _, ok := res[0].(sdk.SingleRecord); !ok {
				t.Errorf("%s %s: ocsf-validate refused the output: %v", v, name, res[0])
			}
		}
	}
	if len(rec.created) > 0 {
		t.Fatalf("schemas were registered: %v", rec.created)
	}
}

// TestSchemaMetadataFromInputIsRemoved: a schema the input record carried does
// not describe the OCSF event, so it must not survive on the output.
func TestSchemaMetadataFromInputIsRemoved(t *testing.T) {
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	r := s3Record(samplePayload(t, "list_users"))
	schema.AttachPayloadSchemaToRecord(r, schema.Schema{Subject: "s3-objects", Version: 4, Type: schema.TypeAvro})
	out := p.Process(context.Background(), []opencdc.Record{r})
	o := out[0].(sdk.SingleRecord)
	if _, has := o.Metadata[opencdc.MetadataPayloadSchemaSubject]; has {
		t.Fatal("input payload schema subject kept")
	}
	if _, has := o.Metadata[opencdc.MetadataPayloadSchemaVersion]; has {
		t.Fatal("input payload schema version kept")
	}
	if r.Metadata[opencdc.MetadataPayloadSchemaSubject] != "s3-objects" {
		t.Fatal("input record metadata was modified")
	}
}

// TestInputWithSchema_OutputHasNoneAndNothingRegistered starts from a record
// that already carries a payload schema (an earlier processor attached one),
// runs it through the processor wrapped in the SDK's default middleware, as
// sdk.Run does, and checks that the output carries no schema metadata and
// that no schema was registered on the way.
func TestInputWithSchema_OutputHasNoneAndNothingRegistered(t *testing.T) {
	rec := &recordingService{SchemaService: sdkschema.NewInMemoryService()}
	prev := sdkschema.SchemaService
	sdkschema.SchemaService = rec
	t.Cleanup(func() { sdkschema.SchemaService = prev })

	// The schema the input carries, registered before the processor runs.
	in, err := sdkschema.Create(context.Background(), schema.TypeAvro, "cloudtrail-events",
		[]byte(`{"type":"record","name":"e","fields":[{"name":"eventName","type":"string"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rec.created = nil

	var sd opencdc.StructuredData
	if err := json.Unmarshal(samplePayload(t, "list_users"), &sd); err != nil {
		t.Fatal(err)
	}
	r := s3Record(sd)
	schema.AttachPayloadSchemaToRecord(r, in)
	if r.Metadata[opencdc.MetadataPayloadSchemaSubject] != "cloudtrail-events" {
		t.Fatal("input has no schema metadata")
	}
	for _, v := range []string{"1.3.0", "1.10.0"} {
		p := withMiddleware(t, NewProcessor(), v)
		out := p.Process(context.Background(), []opencdc.Record{r})
		o, ok := out[0].(sdk.SingleRecord)
		if !ok {
			t.Fatalf("%s: %v", v, out[0])
		}
		for _, k := range []string{opencdc.MetadataPayloadSchemaSubject, opencdc.MetadataPayloadSchemaVersion} {
			if _, has := o.Metadata[k]; has {
				t.Fatalf("%s: output carries %s=%s", v, k, o.Metadata[k])
			}
		}
		if _, ok := o.Payload.After.(opencdc.StructuredData); !ok {
			t.Fatalf("%s: payload %T was encoded", v, o.Payload.After)
		}
	}
	if len(rec.created) > 0 {
		t.Fatalf("schemas were registered: %v", rec.created)
	}
}

// TestMiddlewareOptions_EncodeOff pins the defaults the processor sets: the
// schema-encode middleware is off for key and payload.
func TestMiddlewareOptions_EncodeOff(t *testing.T) {
	opts := NewProcessor().MiddlewareOptions()
	found := false
	for _, o := range opts {
		if c, ok := o.(sdk.ProcessorWithSchemaEncodeConfig); ok {
			found = true
			if c.PayloadEnabled == nil || *c.PayloadEnabled || c.KeyEnabled == nil || *c.KeyEnabled {
				t.Fatalf("encode not off: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("no ProcessorWithSchemaEncodeConfig")
	}
}

func TestErrors(t *testing.T) {
	p := withMiddleware(t, NewProcessor(), "1.10.0")
	badTime := strings.Replace(string(samplePayload(t, "list_users")), `"eventTime": "2023-07-10T11:43:`, `"eventTime": "yesterday`, 1)
	if !strings.Contains(badTime, "yesterday") {
		t.Fatal("sample shape changed")
	}
	dup := strings.Replace(string(samplePayload(t, "list_users")), `"eventName": "ListUsers"`, `"eventName": "DeleteTrail", "eventName": "ListUsers"`, 1)
	for in, code := range map[string]string{
		badTime:   "ocsf.cloudtrail.eventTime_unconvertible",
		dup:       CodePayloadInvalid,
		"[]":      CodePayloadInvalid,
		"":        CodePayloadInvalid,
		`{"":1}`:  CodePayloadInvalid,
		`{"a":1}`: "ocsf.cloudtrail.eventTime_unconvertible",
	} {
		out := p.Process(context.Background(), []opencdc.Record{s3Record(opencdc.RawData(in))})
		er, ok := out[0].(sdk.ErrorRecord)
		if !ok || !strings.HasPrefix(er.Error.Error(), code+":") {
			t.Errorf("%.40q: want %s, got %v", in, code, out[0])
		}
		var ce *CodedError
		if !errors.As(er.Error, &ce) || ce.Code != code {
			t.Errorf("%.40q: code %v", in, er.Error)
		}
	}
}

func TestUnknownTypeCounted(t *testing.T) {
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	in := []opencdc.Record{
		s3Record(samplePayload(t, "check_mfa")), s3Record(samplePayload(t, "check_mfa")),
		s3Record(samplePayload(t, "shared_snapshot_volume_created")), s3Record(samplePayload(t, "list_users")),
	}
	out := p.Process(context.Background(), in)
	if got := out[0].(sdk.SingleRecord).Metadata[MetadataUnknownType]; got != "AwsConsoleSignIn/signin.amazonaws.com/CheckMfa" {
		t.Fatalf("metadata %q", got)
	}
	if _, has := out[3].(sdk.SingleRecord).Metadata[MetadataUnknownType]; has {
		t.Fatal("known type flagged")
	}
	c := p.UnknownCounts()
	if c["AwsConsoleSignIn/signin.amazonaws.com/CheckMfa"] != 2 || c["AwsServiceEvent/ec2.amazonaws.com/SharedSnapshotVolumeCreated"] != 1 || len(c) != 2 {
		t.Fatalf("counts %v", c)
	}
}

func TestConfigure(t *testing.T) {
	for _, cfg := range []config.Config{{}, {"version": "1.4.0"}} {
		if err := (&Processor{}).Configure(context.Background(), cfg); err == nil {
			t.Errorf("%v configured", cfg)
		}
	}
	spec, err := NewProcessor().Specification()
	if err != nil || spec.Name != "ocsf-cloudtrail" {
		t.Fatal(spec, err)
	}
}

// FuzzProcess: arbitrary payloads never panic; each record either fails with
// an ocsf.cloudtrail.* code or comes out as an event ocsf-validate accepts.
func FuzzProcess(f *testing.F) {
	for _, n := range []string{"list_users", "console_login", "assume_role", "create_user", "check_mfa"} {
		b, err := os.ReadFile(filepath.Join("testdata", "samples", n+".json"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"eventTime":"2023-07-10T11:45:00Z","eventTime":"x"}`))
	f.Add([]byte(`{"eventType":"AwsApiCall","eventName":"GetX","eventTime":"2023-07-10T11:45:00Z","resources":"x"}`))
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": "1.10.0"}); err != nil {
		f.Fatal(err)
	}
	v := ocsfvalidate.NewProcessor()
	if err := v.Configure(context.Background(), config.Config{"version": "1.10.0"}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		out := p.Process(context.Background(), []opencdc.Record{s3Record(opencdc.RawData(b))})
		switch o := out[0].(type) {
		case sdk.ErrorRecord:
			if !strings.HasPrefix(o.Error.Error(), "ocsf.cloudtrail.") {
				t.Fatalf("uncoded error %v", o.Error)
			}
		case sdk.SingleRecord:
			if res := v.Process(context.Background(), []opencdc.Record{opencdc.Record(o)}); res[0] == nil {
				t.Fatal("no result")
			} else if er, bad := res[0].(sdk.ErrorRecord); bad {
				t.Fatalf("mapped event fails ocsf-validate: %v", er.Error)
			}
		default:
			t.Fatalf("%T", o)
		}
	})
}

// TestUnmappedNumbersCrossTheHostBoundaryExactly: unmapped keeps original
// values, numbers as json.Number. Processor SDK v0.10.2 always declares
// structured values v2, which carries them exactly; under v1 (a protobuf
// Struct, float64 numbers) an integer above 2^53 is refused, never rounded.
func TestUnmappedNumbersCrossTheHostBoundaryExactly(t *testing.T) {
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	in := strings.Replace(string(samplePayload(t, "list_users")), `"requestParameters": null`,
		`"requestParameters": {"big": 9007199254740993, "dec": 0.1000000000000000055511151231257827, "neg": -1e400}`, 1)
	if !strings.Contains(in, "9007199254740993") {
		t.Fatal("sample shape changed")
	}
	out := p.Process(context.Background(), []opencdc.Record{s3Record(opencdc.RawData(in))})
	r, ok := out[0].(sdk.SingleRecord)
	if !ok {
		t.Fatalf("%v", out[0])
	}
	um := r.Payload.After.(opencdc.StructuredData)["unmapped"].(map[string]any)
	rp, ok := um["requestParameters"].(map[string]any)
	if !ok || rp["big"] != json.Number("9007199254740993") {
		t.Fatalf("unmapped requestParameters %#v", um["requestParameters"])
	}

	var v2 opencdcv2.Record
	if err := opencdc.Record(r).ToProtoV2(&v2); err != nil {
		t.Fatalf("v2: %v", err)
	}
	var back opencdc.Record
	if err := back.FromProtoV2(&v2); err != nil {
		t.Fatal(err)
	}
	brp := back.Payload.After.(opencdc.StructuredData)["unmapped"].(map[string]any)["requestParameters"].(map[string]any)
	// v2 returns an integer that fits as int64 and any other number as a
	// json.Number with its original literal; either way the value is exact.
	if got, ok := brp["big"].(int64); !ok || got != 9007199254740993 {
		t.Errorf("v2 big: %#v", brp["big"])
	}
	for k, want := range map[string]string{"dec": "0.1000000000000000055511151231257827", "neg": "-1e400"} {
		got, ok := brp[k].(json.Number)
		if !ok || got.String() != want {
			t.Errorf("v2 %s: %#v, want %s", k, brp[k], want)
		}
	}

	var v1 opencdcv1.Record
	if err := opencdc.Record(r).ToProto(&v1); !errors.Is(err, opencdc.ErrIntegerNotRepresentable) {
		t.Fatalf("v1: want ErrIntegerNotRepresentable, got %v", err)
	}
}

// TestSpecification_VersionStamp is run by scripts/build-sign-processors.sh
// with EXPECT_VERSION set and the release's -ldflags -X flag: it fails if the
// flag does not reach the version the specification reports, so a release can
// never publish a "devel" artifact. Without EXPECT_VERSION it checks the
// development default.
func TestSpecification_VersionStamp(t *testing.T) {
	want := os.Getenv("EXPECT_VERSION")
	if want == "" {
		want = "devel"
	}
	spec, err := NewProcessor().Specification()
	if err != nil {
		t.Fatal(err)
	}
	if spec.Version != want {
		t.Fatalf("specification version %q, want %q", spec.Version, want)
	}
}
