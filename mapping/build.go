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
	"net"
	"strconv"
	"strings"

	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
)

// Vendor and product of every event.
const (
	VendorName  = "AWS"
	ProductName = "CloudTrail"
)

const (
	severityInformational = 1
	statusSuccess         = 1
	statusFailure         = 2
	activityOther         = 99
	userTypeOther         = 99 // user.type_id Other, used for an IAM role

	statusNameSuccess = "Success"
	statusNameFailure = "Failure"
)

type builder struct {
	m   *Mapper
	t   *tracker
	out map[string]any
}

// set writes v at an OCSF path ("actor.user.name", "resources[0].uid"),
// creating objects and arrays on the way.
func (b *builder) set(path string, v any) {
	steps := splitPath(path)
	var cur any = b.out
	for i, step := range steps {
		last := i == len(steps)-1
		next := ""
		if !last {
			next = steps[i+1]
		}
		_, nextIsIndex := atoi(next)
		switch c := cur.(type) {
		case map[string]any:
			if last {
				c[step] = v
				return
			}
			child, ok := c[step]
			if !ok {
				if nextIsIndex {
					child = []any{}
				} else {
					child = map[string]any{}
				}
				c[step] = child
			}
			if arr, isArr := child.([]any); isArr {
				idx, _ := atoi(next)
				for len(arr) <= idx {
					arr = append(arr, map[string]any{})
				}
				c[step] = arr
				child = arr
			}
			cur = child
		case []any:
			idx, _ := atoi(step)
			if last {
				c[idx] = v
				return
			}
			cur = c[idx]
		}
	}
}

func atoi(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0
}

// header sets the attributes every event has.
func (b *builder) header(classUID, categoryUID, activityID int, millis int64) {
	b.out["class_uid"] = classUID
	b.out["category_uid"] = categoryUID
	b.out["activity_id"] = activityID
	b.out["type_uid"] = ocsf.TypeUID(classUID, activityID)
	b.out["severity_id"] = severityInformational
	b.out["time"] = millis
	md := map[string]any{
		"version": b.m.s.Version,
		"product": map[string]any{"name": ProductName, "vendor_name": VendorName},
	}
	if classUID != ClassBaseEvent {
		md["profiles"] = []any{"cloud"}
	}
	b.out["metadata"] = md
}

// mapString places a string field when present.
func (b *builder) mapString(in, out string) error {
	s, ok, err := b.t.str(in, out)
	if err != nil || !ok {
		return err
	}
	b.set(out, s)
	return nil
}

// common maps the fields every CloudTrail API event has.
func (b *builder) common(name string) error {
	t := b.t
	for _, f := range [][2]string{
		{"eventID", "metadata.uid"},
		{"eventVersion", "metadata.log_version"},
		{"eventSource", "api.service.name"},
		{fieldEventName, "api.operation"},
		{"requestID", "api.request.uid"},
		{"apiVersion", "api.version"},
		{"awsRegion", "cloud.region"},
		{"recipientAccountId", "cloud.account.uid"},
		{"userAgent", "http_request.user_agent"},
		{"errorCode", "status_code"},
		{"errorMessage", "status_detail"},
	} {
		if err := b.mapString(f[0], f[1]); err != nil {
			return err
		}
	}
	b.set("metadata.event_code", name)
	b.set("cloud.provider", VendorName)

	if ip, err := t.peekString("sourceIPAddress"); err != nil {
		return err
	} else if ip != "" {
		// An AWS service calling on a user's behalf appears by its
		// domain ("iam.amazonaws.com") instead of an IP address.
		out := "src_endpoint.domain"
		if net.ParseIP(ip) != nil {
			out = "src_endpoint.ip"
		}
		t.place("sourceIPAddress", out)
		b.set(out, ip)
	}

	if _, failed := t.get("errorCode"); failed {
		b.out["status_id"] = statusFailure
		b.out["status"] = statusNameFailure
	} else {
		b.out["status_id"] = statusSuccess
		b.out["status"] = statusNameSuccess
	}
	return b.actor()
}

// actor maps userIdentity.
func (b *builder) actor() error {
	for _, f := range [][2]string{
		{"userIdentity.type", "actor.user.type"},
		{"userIdentity.principalId", "actor.user.uid"},
		{"userIdentity.arn", "actor.user.uid_alt"},
		{fieldUserName, "actor.user.name"},
		{"userIdentity.accountId", "actor.user.account.uid"},
		{"userIdentity.accessKeyId", "actor.user.credential_uid"},
		{"userIdentity.invokedBy", "actor.invoked_by"},
		{"userIdentity.sessionContext.sessionIssuer.arn", "actor.session.issuer"},
	} {
		if err := b.mapString(f[0], f[1]); err != nil {
			return err
		}
	}
	mfa, err := b.t.peekString("userIdentity.sessionContext.attributes.mfaAuthenticated")
	if err != nil {
		return err
	}
	switch mfa {
	case "":
	case "true", "false":
		b.t.place("userIdentity.sessionContext.attributes.mfaAuthenticated", "actor.session.is_mfa")
		b.set("actor.session.is_mfa", mfa == "true")
	default:
		return unconvertible("userIdentity.sessionContext.attributes.mfaAuthenticated", "is neither \"true\" nor \"false\"")
	}
	if c, _ := b.t.peekString("userIdentity.sessionContext.attributes.creationDate"); c != "" {
		ms, exact, err := b.t.timeMillis("userIdentity.sessionContext.attributes.creationDate")
		if err != nil {
			return err
		}
		b.t.placeTime("userIdentity.sessionContext.attributes.creationDate", "actor.session.created_time", exact)
		b.set("actor.session.created_time", ms)
	}
	return nil
}

// copyActorUser repeats the actor's user as the event's user (the subject of
// an authentication, or the target of a change made to oneself).
func (b *builder) copyActorUser() {
	actor, _ := b.out["actor"].(map[string]any)
	if u, ok := actor["user"].(map[string]any); ok {
		cp := make(map[string]any, len(u))
		for k, v := range u {
			cp[k] = v
		}
		b.out["user"] = cp
	}
}

// --- API Activity -------------------------------------------------------------

// apiActivityID derives the OCSF API Activity activity from the verb that
// starts a CloudTrail eventName. OCSF 1.10.0 has List (5); 1.3.0 reads lists.
func (m *Mapper) apiActivityID(name string) int {
	verb := name
	for i := 1; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' {
			verb = name[:i]
			break
		}
	}
	switch verb {
	case "Create", "Put", "Add", "Run", "Register", "Import", "Upload", "Allocate", "Request", "Issue":
		return 1
	case "Get", "Describe", "Head", "Lookup", "Check", "Search", "Select", "Download", "Batch":
		if verb == "Batch" && !strings.HasPrefix(name, "BatchGet") {
			return activityOther
		}
		return 2
	case "List":
		if m.v110() {
			return 5
		}
		return 2
	case "Update", "Modify", "Set", "Change", "Enable", "Disable", "Attach", "Detach", "Associate",
		"Disassociate", "Tag", "Untag", "Reset", "Replace", "Start", "Stop", "Reboot", "Restore", "Rotate":
		return 3
	case "Delete", "Remove", "Terminate", "Revoke", "Deregister", "Release", "Cancel", "Purge":
		return 4
	}
	return activityOther
}

func (b *builder) apiActivity(name string, millis int64) (int, error) {
	act := b.m.apiActivityID(name)
	b.header(ClassAPIActivity, 6, act, millis)
	if act == activityOther {
		b.out["activity_name"] = name
	}
	if err := b.common(name); err != nil {
		return 0, err
	}
	return ClassAPIActivity, b.resources()
}

// resources maps CloudTrail resources[] to OCSF resources[]. An element field
// it does not know stays in unmapped under resources[i].<field>.
func (b *builder) resources() error {
	v, ok := b.t.get("resources")
	if !ok || v == nil {
		return nil
	}
	arr, isArr := v.([]any)
	if !isArr {
		return unconvertible("resources", "is a %s, not an array", jsonKind(v))
	}
	for i, el := range arr {
		if _, isObj := el.(map[string]any); !isObj {
			continue // stays in unmapped as resources[i]
		}
		p := "resources[" + strconv.Itoa(i) + "]"
		for _, f := range [][2]string{{"ARN", "uid"}, {"type", "type"}, {"accountId", "owner.account.uid"}} {
			if err := b.mapString(p+"."+f[0], p+"."+f[1]); err != nil {
				return err
			}
		}
	}
	// set() may have left gaps (elements with no mapped field): drop the
	// empty objects it created so that no meaningless resource is emitted.
	if res, ok := b.out["resources"].([]any); ok {
		kept := res[:0]
		for _, r := range res {
			if m, _ := r.(map[string]any); len(m) > 0 {
				kept = append(kept, r)
			}
		}
		b.out["resources"] = kept
	}
	return nil
}

// --- Authentication -------------------------------------------------------------

func (b *builder) authentication(name string, millis int64) (int, error) {
	b.header(ClassAuthentication, 3, 1, millis) // 1: Logon
	if err := b.common(name); err != nil {
		return 0, err
	}
	b.copyActorUser()
	if name == eventConsoleLogin {
		res, err := b.t.peekString("responseElements.ConsoleLogin")
		if err != nil {
			return 0, err
		}
		switch res {
		case "":
		case statusNameSuccess, statusNameFailure:
			b.t.place("responseElements.ConsoleLogin", "status_id")
			if res == statusNameFailure {
				b.out["status_id"], b.out["status"] = statusFailure, statusNameFailure
			}
		default:
			return 0, unconvertible("responseElements.ConsoleLogin", "is neither Success nor Failure")
		}
		mfa, err := b.t.peekString("additionalEventData.MFAUsed")
		if err != nil {
			return 0, err
		}
		switch mfa {
		case "":
		case "Yes", "No":
			b.t.place("additionalEventData.MFAUsed", "is_mfa")
			b.out["is_mfa"] = mfa == "Yes"
		default:
			return 0, unconvertible("additionalEventData.MFAUsed", "is neither Yes nor No")
		}
		return ClassAuthentication, nil
	}
	// STS: the session the call created.
	for _, f := range [][2]string{
		{"requestParameters.roleArn", "session.issuer"},
		{"responseElements.assumedRoleUser.arn", "session.uid"},
		{"responseElements.credentials.accessKeyId", "session.credential_uid"},
	} {
		if err := b.mapString(f[0], f[1]); err != nil {
			return 0, err
		}
	}
	return ClassAuthentication, nil
}

// --- Account Change (1.3.0) / User Management (1.10.0) --------------------------

// iamActivities maps IAM calls that change a user or role to the Account
// Change (1.3.0) and User Management (1.10.0) activity ids.
var iamActivities = map[string][2]int{
	"CreateUser": {1, 1}, "CreateRole": {1, 1},
	"DeleteUser": {6, 3}, "DeleteRole": {6, 3},
	"UpdateUser": {99, 2}, "UpdateRole": {99, 2}, "UpdateAssumeRolePolicy": {99, 2},
	"CreateLoginProfile": {3, 8}, "UpdateLoginProfile": {3, 8}, "ChangePassword": {3, 8},
	"DeleteLoginProfile": {99, 99},
	"AttachUserPolicy":   {7, 10}, "AttachRolePolicy": {7, 10}, "PutUserPolicy": {7, 10}, "PutRolePolicy": {7, 10},
	"DetachUserPolicy": {8, 11}, "DetachRolePolicy": {8, 11}, "DeleteUserPolicy": {8, 11}, "DeleteRolePolicy": {8, 11},
	"CreateAccessKey": {99, 18}, "DeleteAccessKey": {99, 19}, "UpdateAccessKey": {99, 2},
	"EnableMFADevice": {10, 12}, "DeactivateMFADevice": {11, 13},
}

func (b *builder) accountChange(name string, millis int64) (int, error) {
	acts := iamActivities[name]
	classUID, act := ClassAccountChange, acts[0]
	if b.m.v110() {
		classUID, act = ClassUserManagement, acts[1]
	}
	b.header(classUID, 3, act, millis)
	if act == activityOther {
		b.out["activity_name"] = name
	}
	if err := b.common(name); err != nil {
		return 0, err
	}
	// The target: a user, a role, or (no name given) the caller.
	switch {
	case b.has("requestParameters.userName"):
		if err := b.mapString("requestParameters.userName", "user.name"); err != nil {
			return 0, err
		}
		b.set("user.type", "IAMUser")
		b.set("user.type_id", 1)
	case b.has("requestParameters.roleName"):
		if err := b.mapString("requestParameters.roleName", "user.name"); err != nil {
			return 0, err
		}
		b.set("user.type", "Role")
		b.set("user.type_id", userTypeOther)
	default:
		b.copyActorUser()
	}
	pol := "policy"
	if b.m.v110() {
		pol = "policies[0]"
	}
	for _, f := range [][2]string{{"requestParameters.policyArn", pol + ".uid"}, {"requestParameters.policyName", pol + ".name"}} {
		if err := b.mapString(f[0], f[1]); err != nil {
			return 0, err
		}
	}
	return classUID, nil
}

func (b *builder) has(path string) bool {
	v, ok := b.t.get(path)
	s, isStr := v.(string)
	return ok && isStr && s != ""
}
