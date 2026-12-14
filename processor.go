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

//go:generate paramgen -output=paramgen_proc.go ProcessorConfig

// Package ocsfcloudtrail is the ocsf-cloudtrail processor: it maps each AWS
// CloudTrail event (one record per event, as the s3 connector's cloudtrail
// reader produces them) to OCSF 1.3.0 or 1.10.0 and attaches the class's
// record schema. See package mapping for the field mapping.
package ocsfcloudtrail

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"sync"

	"github.com/conduitio/conduit-commons/config"
	"github.com/conduitio/conduit-commons/opencdc"
	"github.com/conduitio/conduit-processor-ocsf-cloudtrail/mapping"
	ocsfvalidate "github.com/conduitio/conduit-processor-ocsf-validate"
	sdk "github.com/conduitio/conduit-processor-sdk"
)

// Codes of the processor's own errors. Unconvertible fields have the code
// ocsf.cloudtrail.<field>_unconvertible (mapping.UnconvertibleError).
const (
	CodePayloadInvalid = "ocsf.cloudtrail.payload_invalid"
)

// MetadataUnknownType is set on a record mapped to the Base Event because
// its type is unknown: eventType/eventSource/eventName.
const MetadataUnknownType = "ocsf.cloudtrail.unknown_type"

// unknownLogEvery is how often a repeated unknown type is logged again.
const unknownLogEvery = 1000

var version = "devel"

// Processor is the ocsf-cloudtrail processor.
type Processor struct {
	sdk.UnimplementedProcessor

	config ProcessorConfig
	mapper *mapping.Mapper

	mu      sync.Mutex
	unknown map[string]uint64
}

// ProcessorConfig is the configuration of the processor.
type ProcessorConfig struct {
	// Version is the OCSF version to emit: 1.3.0 (Amazon Security Lake; IAM
	// user and role changes map to Account Change, 3001) or 1.10.0 (they map
	// to User Management, 3007).
	Version string `json:"version" validate:"required,inclusion=1.3.0|1.10.0"`
}

// NewProcessor returns the processor; the SDK adds its default middleware.
func NewProcessor() sdk.Processor {
	return &Processor{}
}

// Specification implements sdk.Processor.
func (p *Processor) Specification() (sdk.Specification, error) {
	return sdk.Specification{
		Name:    "ocsf-cloudtrail",
		Summary: "Maps AWS CloudTrail events to OCSF 1.3.0 or 1.10.0.",
		Description: `Maps each record's payload, one AWS CloudTrail event, to an OCSF event: API Activity (6003) by default,
Authentication (3002) for console sign-ins and STS role and session calls, Account Change (3001, OCSF 1.3.0) or User
Management (3007, OCSF 1.10.0) for IAM user and role changes, and Base Event (0) for an event type it does not know.
Every CloudTrail field the mapping does not place goes to unmapped, keyed by its path, as JSON text. A value that
cannot be converted fails the record (DLQ) with ocsf.cloudtrail.<field>_unconvertible. The record schema of the
output is a structured record without schema metadata.`,
		Version:    version,
		Author:     "Meroxa, Inc.",
		Parameters: p.config.Parameters(),
	}, nil
}

// Configure implements sdk.Processor.
func (p *Processor) Configure(ctx context.Context, cfg config.Config) error {
	if err := sdk.ParseConfig(ctx, cfg, &p.config, ProcessorConfig{}.Parameters()); err != nil {
		return fmt.Errorf("failed to parse configuration: %w", err)
	}
	m, err := mapping.New(p.config.Version)
	if err != nil {
		return fmt.Errorf("version: %w", err)
	}
	p.mapper = m
	p.unknown = map[string]uint64{}
	return nil
}

// CodedError is a record failure with a stable code.
type CodedError struct {
	Code string
	Err  error
}

func (e *CodedError) Error() string {
	var ue *mapping.UnconvertibleError
	if errors.As(e.Err, &ue) {
		return e.Code + ": " + ue.Reason
	}
	return e.Code + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *CodedError) Unwrap() error { return e.Err }

// MiddlewareOptions turns off the SDK's schema encoding of the key and the
// payload: the processor emits structured records without a schema, and an
// encoder that infers and registers schema versions must not run on them.
func (p *Processor) MiddlewareOptions() []sdk.ProcessorMiddlewareOption {
	off := false
	return []sdk.ProcessorMiddlewareOption{
		sdk.ProcessorWithSchemaEncodeConfig{PayloadEnabled: &off, KeyEnabled: &off},
	}
}

// Process implements sdk.Processor: one result per record, in order.
func (p *Processor) Process(ctx context.Context, recs []opencdc.Record) []sdk.ProcessedRecord {
	out := make([]sdk.ProcessedRecord, 0, len(recs))
	for _, r := range recs {
		rec, err := p.process(ctx, r)
		if err != nil {
			out = append(out, sdk.ErrorRecord{Error: err})
			continue
		}
		out = append(out, sdk.SingleRecord(rec))
	}
	return out
}

func (p *Processor) process(ctx context.Context, r opencdc.Record) (opencdc.Record, error) {
	// ocsfvalidate.Decode refuses anything but one JSON object and any key
	// repeated in an object, which would map a value no one checked.
	ev, err := ocsfvalidate.Decode(r.Payload.After)
	if err != nil {
		return r, &CodedError{Code: CodePayloadInvalid, Err: err}
	}
	res, err := p.mapper.Map(ev)
	if err != nil {
		var ue *mapping.UnconvertibleError
		if errors.As(err, &ue) {
			return r, &CodedError{Code: ue.Code(), Err: ue}
		}
		var ie *mapping.InvalidMappingError
		if errors.As(err, &ie) {
			return r, &CodedError{Code: mapping.CodeMappingInvalid, Err: ie}
		}
		return r, &CodedError{Code: CodePayloadInvalid, Err: err}
	}
	out := r
	out.Metadata = make(opencdc.Metadata, len(r.Metadata)+1)
	maps.Copy(out.Metadata, r.Metadata)
	// The payload is a new OCSF event: a schema the input carried does not
	// describe it.
	delete(out.Metadata, opencdc.MetadataPayloadSchemaSubject)
	delete(out.Metadata, opencdc.MetadataPayloadSchemaVersion)
	if res.UnknownType != "" {
		out.Metadata[MetadataUnknownType] = res.UnknownType
		p.countUnknown(ctx, res.UnknownType)
	}
	out.Payload = opencdc.Change{Before: nil, After: opencdc.StructuredData(res.Event)}
	return out, nil
}

func (p *Processor) countUnknown(ctx context.Context, typ string) {
	p.mu.Lock()
	p.unknown[typ]++
	n := p.unknown[typ]
	p.mu.Unlock()
	if n == 1 || n%unknownLogEvery == 0 {
		sdk.Logger(ctx).Info().Str("type", typ).Str("count", strconv.FormatUint(n, 10)).
			Msg("CloudTrail event type has no OCSF mapping; mapped to Base Event (0) with every field in unmapped")
	}
}

// UnknownCounts returns how many events of each unknown type were mapped to
// the Base Event.
func (p *Processor) UnknownCounts() map[string]uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]uint64, len(p.unknown))
	for k, v := range p.unknown {
		out[k] = v
	}
	return out
}
