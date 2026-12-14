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

package mapping

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
)

// CodeUnconvertiblePrefix and the suffix around a CloudTrail field path form
// the code of an *UnconvertibleError, for example
// "ocsf.cloudtrail.eventTime_unconvertible".
const (
	CodeUnconvertiblePrefix = "ocsf.cloudtrail."
	CodeUnconvertibleSuffix = "_unconvertible"
)

// UnconvertibleError is a CloudTrail value the mapping must convert and
// cannot. It names the field, never the value.
type UnconvertibleError struct {
	Field  string
	Reason string
}

// Code is ocsf.cloudtrail.<field>_unconvertible.
func (e *UnconvertibleError) Code() string {
	return CodeUnconvertiblePrefix + e.Field + CodeUnconvertibleSuffix
}

func (e *UnconvertibleError) Error() string {
	return e.Code() + ": " + e.Reason
}

func unconvertible(field, format string, args ...any) error {
	return &UnconvertibleError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// OCSF class uids the mapping emits.
const (
	ClassBaseEvent      = 0
	ClassAccountChange  = 3001 // OCSF 1.3.0
	ClassAuthentication = 3002
	ClassUserManagement = 3007 // OCSF 1.10.0, replaces Account Change
	ClassAPIActivity    = 6003
)

// Result is one mapped event.
type Result struct {
	ClassUID int
	// Event is the OCSF event. Integers are int (integer_t) or int64
	// (long_t), as the record schema expects.
	Event map[string]any
	// Placed maps each CloudTrail path the mapping placed to the OCSF path
	// it went to. Every other path is in Event["unmapped"].
	Placed map[string]string
	// UnknownType is set for a Base Event: eventType/eventSource/eventName.
	UnknownType string
}

// Mapper maps CloudTrail events to one OCSF version.
type Mapper struct {
	s *ocsf.Schema
}

// New returns a Mapper for ocsf.Version130 or ocsf.Version1100.
func New(version string) (*Mapper, error) {
	s, err := ocsf.Load(version)
	if err != nil {
		return nil, fmt.Errorf("mapping: %w", err)
	}
	return &Mapper{s: s}, nil
}

// Version is the OCSF version the Mapper emits.
func (m *Mapper) Version() string { return m.s.Version }

// Schema is the OCSF schema the Mapper emits.
func (m *Mapper) Schema() *ocsf.Schema { return m.s }

func (m *Mapper) v110() bool { return m.s.Version == ocsf.Version1100 }

// Map maps one CloudTrail event, decoded with json.Decoder.UseNumber.
func (m *Mapper) Map(ev map[string]any) (*Result, error) {
	// Invariant 6: an empty key has no path in unmapped; refuse the event
	// rather than drop the field.
	if hasEmptyKey(ev) {
		return nil, ErrEmptyKey
	}
	t := &tracker{src: ev, placed: map[string]string{}}
	eventType, err := t.peekString("eventType")
	if err != nil {
		return nil, err
	}
	source, err := t.peekString("eventSource")
	if err != nil {
		return nil, err
	}
	name, err := t.peekString(fieldEventName)
	if err != nil {
		return nil, err
	}
	millis, timeExact, err := t.timeMillis("eventTime")
	if err != nil {
		return nil, err
	}

	typ := eventType + "/" + source + "/" + name
	kind := classify(eventType, source, name)
	if kind == kindBase {
		return m.baseEvent(ev, millis, typ), nil
	}
	b := &builder{m: m, t: t, out: map[string]any{}}
	t.placeTime("eventTime", "time", timeExact)

	var classUID int
	switch kind {
	case kindAuth:
		classUID, err = b.authentication(name, millis)
	case kindAccount:
		classUID, err = b.accountChange(name, millis)
	case kindAPI, kindBase:
		classUID, err = b.apiActivity(name, millis)
	}
	if err != nil {
		return nil, err
	}
	b.out["unmapped"] = t.unmapped(t.placed)

	// The class needs attributes the event may not have (API Activity needs
	// actor and src_endpoint, from userIdentity and sourceIPAddress). An
	// event without them cannot be that class: it is a Base Event, with
	// every field in unmapped, rather than an invalid one.
	if vs := m.s.Validate(b.out, ocsf.Options{}); len(vs) > 0 {
		var missing []string
		for _, v := range vs {
			if v.Code != ocsf.CodeRequired {
				return nil, &InvalidMappingError{Violations: vs}
			}
			missing = append(missing, v.Path)
		}
		return m.baseEvent(ev, millis, typ+" (missing "+strings.Join(missing, ", ")+")"), nil
	}
	return &Result{ClassUID: classUID, Event: b.out, Placed: t.placed}, nil
}

// baseEvent maps an event to the Base Event with every field in unmapped,
// eventTime included: nothing is placed.
func (m *Mapper) baseEvent(ev map[string]any, millis int64, typ string) *Result {
	b := &builder{m: m, t: &tracker{src: ev, placed: map[string]string{}}, out: map[string]any{}}
	b.header(ClassBaseEvent, 0, 0, millis)
	b.out["unmapped"] = b.t.unmapped(map[string]string{})
	return &Result{ClassUID: ClassBaseEvent, Event: b.out, Placed: map[string]string{}, UnknownType: typ}
}

// CodeMappingInvalid marks a mapped event that breaks an OCSF rule other than
// a missing attribute: a bug in this pack, never passed downstream.
const CodeMappingInvalid = "ocsf.cloudtrail.mapping_invalid"

// InvalidMappingError is a mapped event the OCSF schema refuses.
type InvalidMappingError struct {
	Violations []ocsf.Violation
}

func (e *InvalidMappingError) Error() string {
	parts := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		parts = append(parts, v.String())
	}
	return CodeMappingInvalid + ": " + strings.Join(parts, "; ")
}

// CloudTrail names used in more than one place.
const (
	fieldEventName    = "eventName"
	fieldUserName     = "userIdentity.userName"
	eventConsoleLogin = "ConsoleLogin"
)

type kind int

const (
	kindBase kind = iota
	kindAPI
	kindAuth
	kindAccount
)

// stsAuthentication are the STS calls that authenticate a principal and
// issue session credentials.
var stsAuthentication = map[string]bool{
	"AssumeRole": true, "AssumeRoleWithSAML": true, "AssumeRoleWithWebIdentity": true,
	"GetSessionToken": true, "GetFederationToken": true,
}

func classify(eventType, source, name string) kind {
	switch {
	case name == "":
		return kindBase
	case eventType == "AwsConsoleSignIn" && name == eventConsoleLogin:
		return kindAuth
	case eventType != "AwsApiCall":
		return kindBase
	case source == "sts.amazonaws.com" && stsAuthentication[name]:
		return kindAuth
	case source == "iam.amazonaws.com":
		if _, ok := iamActivities[name]; ok {
			return kindAccount
		}
	}
	return kindAPI
}

// --- tracker: reads CloudTrail paths and records what was placed ------------

type tracker struct {
	src    map[string]any
	placed map[string]string
}

// get returns the value at a dotted path ("a.b", "resources[0].ARN"); ok is
// false when a step is missing.
func (t *tracker) get(path string) (any, bool) {
	var cur any = t.src
	for _, step := range splitPath(path) {
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[step]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			cur = c[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// splitPath splits "a.b[2].c" into a, b, 2, c. A key that contains '.',
// '[', ']' or '\' is written with a backslash before each of them (see
// escapeKey), so every source key round-trips.
func splitPath(p string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '\\':
			if i+1 < len(p) {
				i++
				cur.WriteByte(p[i])
			}
		case '.', '[':
			if cur.Len() > 0 || c == '.' {
				out = append(out, cur.String())
			}
			cur.Reset()
		case ']':
			out = append(out, cur.String())
			cur.Reset()
			if i+1 < len(p) && p[i+1] == '.' {
				i++
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 || len(p) == 0 || p[len(p)-1] == '.' {
		out = append(out, cur.String())
	}
	return out
}

// escapeKey writes a source key as one path step.
func escapeKey(k string) string {
	if !strings.ContainsAny(k, ".[]\\") {
		return k
	}
	var b strings.Builder
	for i := 0; i < len(k); i++ {
		if c := k[i]; c == '.' || c == '[' || c == ']' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(k[i])
	}
	return b.String()
}

func (t *tracker) place(in, out string) {
	if _, ok := t.placed[in]; !ok {
		t.placed[in] = out
	}
}

// peekString reads a string without placing it. Absent or null is "".
func (t *tracker) peekString(path string) (string, error) {
	v, ok := t.get(path)
	if !ok || v == nil {
		return "", nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", unconvertible(path, "is a %s, not a string", jsonKind(v))
	}
	return s, nil
}

// str reads a string and, when it is present and not empty, places it at out.
func (t *tracker) str(path, out string) (string, bool, error) {
	s, err := t.peekString(path)
	if err != nil || s == "" {
		return "", false, err
	}
	t.place(path, out)
	return s, true, nil
}

// timeMillis reads an RFC 3339 time as epoch milliseconds. It is required.
// exact reports whether the milliseconds hold the whole time: no digits below
// a millisecond and a UTC offset of zero. Only an exact time may be placed;
// otherwise the original string stays in unmapped next to the milliseconds
// (invariant 6: a sub-millisecond digit or an offset is never dropped).
func (t *tracker) timeMillis(path string) (ms int64, exact bool, err error) {
	s, err := t.peekString(path)
	if err != nil {
		return 0, false, err
	}
	if s == "" {
		return 0, false, unconvertible(path, "missing")
	}
	tm, perr := time.Parse(time.RFC3339Nano, s)
	if perr != nil {
		return 0, false, unconvertible(path, "not an RFC 3339 time")
	}
	_, offset := tm.Zone()
	return tm.UnixMilli(), offset == 0 && tm.Nanosecond()%int(time.Millisecond) == 0, nil
}

// placeTime places a time read by timeMillis only when it is exact.
func (t *tracker) placeTime(path, out string, exact bool) {
	if exact {
		t.place(path, out)
	}
}

// unmapped is every source path not in placed, with its original decoded
// value (json.Number keeps numbers exact): whole subtrees where nothing under
// them was placed, leaves elsewhere.
func (t *tracker) unmapped(placed map[string]string) map[string]any {
	out := map[string]any{}
	prefixes := map[string]bool{}
	for p := range placed {
		for i := range p {
			if p[i] == '.' || p[i] == '[' {
				prefixes[p[:i]] = true
			}
		}
	}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		if _, ok := placed[path]; ok {
			return
		}
		if !prefixes[path] && path != "" {
			out[path] = v
			return
		}
		switch c := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(c))
			for k := range c {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := escapeKey(k)
				if path != "" {
					p = path + "." + p
				}
				walk(c[k], p)
			}
		case []any:
			for i, el := range c {
				walk(el, path+"["+strconv.Itoa(i)+"]")
			}
		default:
			out[path] = v
		}
	}
	walk(t.src, "")
	return out
}

func jsonKind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case bool:
		return "boolean"
	case json.Number, float64:
		return "number"
	case string:
		return "string"
	}
	return fmt.Sprintf("%T", v)
}

// ErrEmptyKey is returned for an event with an empty object key anywhere: it
// has no path, so it could not be kept in unmapped.
var ErrEmptyKey = errors.New("CloudTrail event has an empty object key")

func hasEmptyKey(v any) bool {
	switch c := v.(type) {
	case map[string]any:
		for k, x := range c {
			if k == "" || hasEmptyKey(x) {
				return true
			}
		}
	case []any:
		for _, x := range c {
			if hasEmptyKey(x) {
				return true
			}
		}
	}
	return false
}
