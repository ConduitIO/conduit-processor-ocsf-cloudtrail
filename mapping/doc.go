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

// Package mapping maps one AWS CloudTrail event to an OCSF event, for OCSF
// 1.3.0 (Amazon Security Lake) or 1.10.0 (design decision D4 of
// ConduitIO/conduit#3799).
//
// Invariant 6: no CloudTrail field disappears. Every field the mapping places
// in an OCSF attribute is recorded in Result.Placed; every other field goes to
// the OCSF unmapped object, keyed by its original path (for example
// "requestParameters.policyDocument" or "resources[0].extra") with its
// original decoded value: objects, arrays, strings, booleans, null and
// json.Number, which keeps every number exact. A time is placed only when
// its milliseconds hold all of it; otherwise its original string also stays
// in unmapped. A value the mapping must convert and
// cannot (a timestamp that is not RFC 3339, an MFA flag that is not a
// boolean) is an *UnconvertibleError, never a silent default.
//
// An event whose type the mapping does not know (an eventType other than
// AwsApiCall or a ConsoleLogin sign-in, or no eventName) maps to the Base
// Event class 0 with every field in unmapped; Result.UnknownType names it.
//
// The mapping is a pure function of its input and is safe for concurrent use.
package mapping
