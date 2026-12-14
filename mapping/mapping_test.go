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
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
	"pgregory.net/rapid"
)

var update = flag.Bool("update", false, "rewrite testdata/golden")

var versions = []string{ocsf.Version130, ocsf.Version1100}

// tb is what both *testing.T and *rapid.T provide.
type tb interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
}

func decodeJSON(t tb, b []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func sample(t testing.TB, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", "samples", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return decodeJSON(t, b)
}

func mapper(t testing.TB, v string) *Mapper {
	t.Helper()
	m, err := New(v)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// wantClass is the class each sample maps to, per version.
var wantClass = map[string][2]int{
	"assume_role":                          {3002, 3002},
	"console_login":                        {3002, 3002},
	"create_user":                          {3001, 3007},
	"delete_user":                          {3001, 3007},
	"create_role":                          {3001, 3007},
	"attach_role_policy":                   {3001, 3007},
	"put_role_policy":                      {3001, 3007},
	"create_access_key":                    {3001, 3007},
	"create_login_profile":                 {3001, 3007},
	"get_caller_identity":                  {6003, 6003},
	"list_users":                           {6003, 6003},
	"run_instances":                        {6003, 6003},
	"get_bucket_public_access_block_error": {6003, 6003},
	"check_mfa":                            {0, 0},
	"shared_snapshot_volume_created":       {0, 0},
}

// TestGolden maps every sample with both versions and compares with
// testdata/golden/<version>/<sample>.json (go test -update rewrites them).
// Every output must pass ocsf-validate's rules for its version.
func TestGolden(t *testing.T) {
	if len(wantClass) != 15 {
		t.Fatal("sample table changed")
	}
	for vi, v := range versions {
		m := mapper(t, v)
		for name, classes := range wantClass {
			t.Run(v+"/"+name, func(t *testing.T) {
				res, err := m.Map(sample(t, name))
				if err != nil {
					t.Fatal(err)
				}
				if res.ClassUID != classes[vi] {
					t.Fatalf("class %d, want %d", res.ClassUID, classes[vi])
				}
				got, err := json.MarshalIndent(res.Event, "", " ")
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, '\n')
				file := filepath.Join("..", "testdata", "golden", v, name+".json")
				if *update {
					if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, got, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("differs from %s:\n%s", file, got)
				}
				for _, viol := range m.Schema().Validate(decodeJSON(t, got), ocsf.Options{}) {
					t.Errorf("invalid OCSF %s: %s", v, viol)
				}
			})
		}
	}
}

// leaves lists every leaf path of v: scalars, nulls, and empty objects and
// arrays.
func leaves(v any, path string, out map[string]any) {
	switch c := v.(type) {
	case map[string]any:
		if len(c) == 0 && path != "" {
			out[path] = c
		}
		for k, x := range c {
			p := escapeKey(k)
			if path != "" {
				p = path + "." + p
			}
			leaves(x, p, out)
		}
	case []any:
		if len(c) == 0 {
			out[path] = c
		}
		for i, x := range c {
			leaves(x, path+"["+strconv.Itoa(i)+"]", out)
		}
	default:
		out[path] = v
	}
}

// checkNothingDropped is the invariant 6 property: every source leaf is
// placed (and its value is at the output path) or inside an unmapped entry
// whose value is exactly the source subtree.
func checkNothingDropped(t tb, src map[string]any, res *Result) {
	t.Helper()
	tr := &tracker{src: src}
	um, _ := res.Event["unmapped"].(map[string]any)
	for k, got := range um {
		want, ok := tr.get(k)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Fatalf("unmapped[%q] = %#v, source has %#v", k, got, want)
		}
	}
	out := &tracker{src: res.Event}
	all := map[string]any{}
	leaves(src, "", all)
	paths := make([]string, 0, len(all))
	for p := range all {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if o, ok := res.Placed[p]; ok {
			if v, found := out.get(o); !found || v == nil {
				t.Fatalf("%s placed at %s, which is not set", p, o)
			}
			continue
		}
		covered := false
		for k := range um {
			if p == k || strings.HasPrefix(p, k+".") || strings.HasPrefix(p, k+"[") {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("source field %s is neither placed nor in unmapped", p)
		}
	}
}

func TestNothingDropped_Samples(t *testing.T) {
	for _, v := range versions {
		m := mapper(t, v)
		for name := range wantClass {
			src := sample(t, name)
			res, err := m.Map(src)
			if err != nil {
				t.Fatal(err)
			}
			checkNothingDropped(t, src, res)
		}
	}
}

var eventNames = []string{
	eventConsoleLogin, "CheckMfa", "AssumeRole", "GetSessionToken", "CreateUser", "DeleteRole", "AttachUserPolicy",
	"PutRolePolicy", "CreateAccessKey", "EnableMFADevice", "GetCallerIdentity", "ListBuckets", "RunInstances",
	"DescribeInstances", "DeleteBucket", "TagResource", "Frobnicate", "BatchWriteItem",
}

var sampleNames = func() []string {
	out := make([]string, 0, len(wantClass))
	for k := range wantClass {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}()

func genJSON(t *rapid.T, label string, depth int) any {
	switch rapid.IntRange(0, 6).Draw(t, label) {
	case 0:
		return nil
	case 1:
		return rapid.Bool().Draw(t, label+"b")
	case 2:
		return json.Number(strconv.Itoa(rapid.IntRange(-1000, 1000).Draw(t, label+"n")))
	case 3:
		if depth < 3 {
			m := map[string]any{}
			for i := range rapid.IntRange(0, 3).Draw(t, label+"#") {
				m[rapid.StringMatching(`[a-zA-Z.\-]{1,6}`).Draw(t, label+"k"+strconv.Itoa(i))] = genJSON(t, label+"."+strconv.Itoa(i), depth+1)
			}
			return m
		}
	case 4:
		if depth < 3 {
			a := []any{}
			for i := range rapid.IntRange(0, 2).Draw(t, label+"#") {
				a = append(a, genJSON(t, label+"["+strconv.Itoa(i)+"]", depth+1))
			}
			return a
		}
	}
	return rapid.String().Draw(t, label+"s")
}

// addRandom sets a random new key somewhere in an object tree.
func addRandom(t *rapid.T, obj map[string]any, label string) {
	cur := obj
	for d := 0; d < 3; d++ {
		var objs []string
		for k, v := range cur {
			if _, ok := v.(map[string]any); ok {
				objs = append(objs, k)
			}
		}
		sort.Strings(objs)
		if len(objs) == 0 || rapid.Bool().Draw(t, label+"stop"+strconv.Itoa(d)) {
			break
		}
		cur = cur[rapid.SampledFrom(objs).Draw(t, label+"into"+strconv.Itoa(d))].(map[string]any)
	}
	// keys with '.', '[', ']' and '\' check that unmapped paths stay
	// unambiguous
	k := rapid.StringMatching(`[a-zA-Z.\[\]\\]{1,8}`).Draw(t, label+"key")
	if _, exists := cur[k]; !exists {
		cur[k] = genJSON(t, label+"val", 0)
	}
}

// TestNothingDropped_Property: real samples with random event names and
// random extra fields anywhere map without losing a field, and the output is
// valid OCSF.
func TestNothingDropped_Property(t *testing.T) {
	for _, v := range versions {
		m := mapper(t, v)
		t.Run(v, rapid.MakeCheck(func(rt *rapid.T) {
			src := sample(t, rapid.SampledFrom(sampleNames).Draw(rt, "sample"))
			if rapid.Bool().Draw(rt, "rename") {
				src[fieldEventName] = rapid.SampledFrom(eventNames).Draw(rt, fieldEventName)
			}
			for i := range rapid.IntRange(0, 5).Draw(rt, "extras") {
				addRandom(rt, src, "x"+strconv.Itoa(i))
			}
			res, err := m.Map(src)
			if err != nil {
				var ue *UnconvertibleError
				if !errors.As(err, &ue) {
					rt.Fatalf("error without a code: %v", err)
				}
				return // a random extra replaced nothing; an unconvertible came from the sample itself
			}
			checkNothingDropped(rt, src, res)
			b, err := json.Marshal(res.Event)
			if err != nil {
				rt.Fatal(err)
			}
			for _, viol := range m.Schema().Validate(decodeJSON(rt, b), ocsf.Options{}) {
				rt.Fatalf("invalid OCSF: %s (class %d, eventName %v)", viol, res.ClassUID, src[fieldEventName])
			}
		}))
	}
}

func TestUnconvertible(t *testing.T) {
	for _, tc := range []struct {
		sample, path string
		val          any
		field        string
	}{
		{"list_users", "eventTime", "yesterday", "eventTime"},
		{"list_users", "eventTime", nil, "eventTime"},
		{"list_users", fieldEventName, json.Number("7"), fieldEventName},
		{"list_users", fieldUserName, map[string]any{}, fieldUserName},
		{"assume_role", "userIdentity.sessionContext.attributes.mfaAuthenticated", "maybe", "userIdentity.sessionContext.attributes.mfaAuthenticated"},
		{"assume_role", "userIdentity.sessionContext.attributes.creationDate", "10 July", "userIdentity.sessionContext.attributes.creationDate"},
		{"console_login", "additionalEventData.MFAUsed", "Sometimes", "additionalEventData.MFAUsed"},
		{"console_login", "responseElements.ConsoleLogin", "Maybe", "responseElements.ConsoleLogin"},
		{"run_instances", "resources", "arn:aws:ec2:x", "resources"},
	} {
		for _, v := range versions {
			src := sample(t, tc.sample)
			setPath(t, src, tc.path, tc.val)
			_, err := mapper(t, v).Map(src)
			var ue *UnconvertibleError
			if !errors.As(err, &ue) || ue.Field != tc.field ||
				ue.Code() != "ocsf.cloudtrail."+tc.field+"_unconvertible" {
				t.Errorf("%s %s=%v: %v", v, tc.path, tc.val, err)
			}
		}
	}
}

func setPath(t *testing.T, m map[string]any, path string, v any) {
	t.Helper()
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	if v == nil {
		delete(m, parts[len(parts)-1])
		return
	}
	m[parts[len(parts)-1]] = v
}

func TestUnknownTypeIsBaseEventWithEverythingUnmapped(t *testing.T) {
	for _, v := range versions {
		for _, name := range []string{"check_mfa", "shared_snapshot_volume_created"} {
			src := sample(t, name)
			res, err := mapper(t, v).Map(src)
			if err != nil {
				t.Fatal(err)
			}
			if res.ClassUID != 0 || len(res.Placed) != 0 || res.UnknownType == "" {
				t.Fatalf("%s: %+v", name, res)
			}
			if um := res.Event["unmapped"].(map[string]any); len(um) != len(src) {
				t.Fatalf("%s: %d of %d top-level fields in unmapped", name, len(um), len(src))
			}
		}
	}
	// no eventName at all
	src := sample(t, "list_users")
	delete(src, fieldEventName)
	if res, err := mapper(t, ocsf.Version1100).Map(src); err != nil || res.ClassUID != 0 {
		t.Fatalf("%v %v", res, err)
	}
}

func TestSplitPath(t *testing.T) {
	for in, want := range map[string][]string{
		"a":            {"a"},
		"a.b":          {"a", "b"},
		"a[2].b":       {"a", "2", "b"},
		"a[0][1]":      {"a", "0", "1"},
		`a\.b.c`:       {"a.b", "c"},
		`x\[1\]`:       {"x[1]"},
		`k\\.v`:        {`k\`, "v"},
		"resources[0]": {"resources", "0"},
	} {
		if got := splitPath(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, k := range []string{"a.b", "[x]", `a\b`, "plain", "", "."} {
		if got := splitPath(escapeKey(k)); len(got) != 1 || got[0] != k {
			t.Errorf("escapeKey(%q) does not round-trip: %q", k, got)
		}
	}
}

// TestMissingRequiredFallsBackToBaseEvent: an API call without userIdentity
// or sourceIPAddress cannot be API Activity (actor and src_endpoint are
// required); it becomes a Base Event with everything in unmapped. Found by
// FuzzProcess.
func TestMissingRequiredFallsBackToBaseEvent(t *testing.T) {
	for _, v := range versions {
		src := sample(t, "list_users")
		delete(src, "userIdentity")
		delete(src, "sourceIPAddress")
		res, err := mapper(t, v).Map(src)
		if err != nil {
			t.Fatal(err)
		}
		if res.ClassUID != 0 || !strings.Contains(res.UnknownType, "missing actor, src_endpoint") {
			t.Fatalf("%s: class %d, type %q", v, res.ClassUID, res.UnknownType)
		}
		checkNothingDropped(t, src, res)
	}
}

// TestTimePrecision: a time is placed only when its milliseconds hold all of
// it. Otherwise time still gets the milliseconds and the original string
// stays in unmapped (invariant 6).
func TestTimePrecision(t *testing.T) {
	for _, tc := range []struct {
		in    string
		ms    int64
		exact bool
	}{
		{"2023-07-10T12:23:15Z", 1688991795000, true},
		{"2023-07-10T12:23:15.123Z", 1688991795123, true},
		{"2023-07-10T12:23:15.120000Z", 1688991795120, true},
		{"2023-07-10T12:23:15+00:00", 1688991795000, true},
		{"2023-07-10T12:23:15.1234Z", 1688991795123, false},
		{"2023-07-10T14:23:15+02:00", 1688991795000, false},
	} {
		for _, v := range versions {
			src := sample(t, "list_users")
			src["eventTime"] = tc.in
			res, err := mapper(t, v).Map(src)
			if err != nil {
				t.Fatal(err)
			}
			if res.Event["time"] != tc.ms {
				t.Fatalf("%s: time %v, want %d", tc.in, res.Event["time"], tc.ms)
			}
			_, placed := res.Placed["eventTime"]
			kept, inUnmapped := res.Event["unmapped"].(map[string]any)["eventTime"]
			if placed != tc.exact || inUnmapped == tc.exact || (inUnmapped && kept != tc.in) {
				t.Fatalf("%s: placed %v, unmapped %v %v", tc.in, placed, inUnmapped, kept)
			}
			checkNothingDropped(t, src, res)
		}
	}
	// the same rule for the session creation date, next to a placed sibling
	src := sample(t, "assume_role")
	setPath(t, src, "userIdentity.sessionContext.attributes.mfaAuthenticated", "false")
	setPath(t, src, "userIdentity.sessionContext.attributes.creationDate", "2023-07-10T11:59:59.0000001Z")
	res, err := mapper(t, ocsf.Version1100).Map(src)
	if err != nil {
		t.Fatal(err)
	}
	const p = "userIdentity.sessionContext.attributes.creationDate"
	if _, placed := res.Placed[p]; placed {
		t.Fatal("inexact creationDate placed")
	}
	if res.Event["unmapped"].(map[string]any)[p] != "2023-07-10T11:59:59.0000001Z" {
		t.Fatalf("inexact creationDate not kept: %v", res.Event["unmapped"])
	}
	checkNothingDropped(t, src, res)
}

func TestEmptyKeyRefused(t *testing.T) {
	src := sample(t, "list_users")
	src["requestParameters"] = map[string]any{"": "x"}
	if _, err := mapper(t, ocsf.Version130).Map(src); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("got %v", err)
	}
}

func TestAPIActivityVerbs(t *testing.T) {
	m130, m110 := mapper(t, ocsf.Version130), mapper(t, ocsf.Version1100)
	for name, want := range map[string][2]int{
		"CreateBucket": {1, 1}, "RunInstances": {1, 1}, "GetObject": {2, 2}, "DescribeInstances": {2, 2},
		"ListBuckets": {2, 5}, "BatchGetItem": {2, 2}, "BatchWriteItem": {99, 99}, "UpdateTrail": {3, 3},
		"TagResource": {3, 3}, "DeleteBucket": {4, 4}, "TerminateInstances": {4, 4}, "Frobnicate": {99, 99}, "X": {99, 99},
	} {
		if got := [2]int{m130.apiActivityID(name), m110.apiActivityID(name)}; got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func FuzzMap(f *testing.F) {
	for _, n := range sampleNames {
		b, err := os.ReadFile(filepath.Join("..", "testdata", "samples", n+".json"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"eventType":"AwsApiCall",fieldEventName:"X","eventTime":"2023-07-10T12:00:00Z","resources":[1,{"ARN":2}]}`))
	m130, _ := New(ocsf.Version130)
	m110, _ := New(ocsf.Version1100)
	f.Fuzz(func(t *testing.T, b []byte) {
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		var src map[string]any
		if d.Decode(&src) != nil || src == nil {
			return
		}
		for _, m := range []*Mapper{m130, m110} {
			res, err := m.Map(src)
			if err != nil {
				var ue *UnconvertibleError
				if !errors.As(err, &ue) && !errors.Is(err, ErrEmptyKey) {
					t.Fatalf("uncoded error %v", err)
				}
				continue
			}
			checkNothingDropped(t, src, res)
		}
	})
}
