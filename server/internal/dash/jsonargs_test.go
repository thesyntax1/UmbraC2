package dash

import (
	"reflect"
	"testing"
)

// The browser cannot send []byte through JSON, so it marks binary
// args as {"base64": "...", "bytes": n} and jsonValue turns exactly
// that shape back into bytes before Dispatch/SubmitTask see them
// (artifact.put asserts args["data"].([]byte); without the bridge it
// would silently store an empty body). These tests pin the shape:
// only the exact two-key object whose base64 actually decodes
// converts; everything else -- extra keys, a missing marker,
// undecodable text, a non-string payload -- passes through
// untouched, so ordinary JSON args can never be mangled by accident.

func TestJSONValueBytesBridge(t *testing.T) {
	hi := []byte("hi")
	cases := []struct {
		name string
		in   any
		want any
	}{
		{"exact shape converts", map[string]any{"base64": "aGk=", "bytes": float64(2)}, hi},
		{"extra key passes through",
			map[string]any{"base64": "aGk=", "bytes": float64(2), "x": 1},
			map[string]any{"base64": "aGk=", "bytes": float64(2), "x": 1}},
		{"missing bytes key passes through",
			map[string]any{"base64": "aGk="},
			map[string]any{"base64": "aGk="}},
		{"undecodable base64 passes through",
			map[string]any{"base64": "!!!", "bytes": float64(2)},
			map[string]any{"base64": "!!!", "bytes": float64(2)}},
		{"non-string base64 passes through",
			map[string]any{"base64": 7, "bytes": float64(2)},
			map[string]any{"base64": 7, "bytes": float64(2)}},
		{"string passes through", "hello", "hello"},
		{"number passes through", float64(3), float64(3)},
		{"nil passes through", nil, nil},
		{"nested in a slice converts",
			[]any{map[string]any{"base64": "aGk=", "bytes": float64(2)}},
			[]any{hi}},
		{"nested in a map converts",
			map[string]any{"data": map[string]any{"base64": "aGk=", "bytes": float64(2)}},
			map[string]any{"data": hi}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := jsonValue(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("jsonValue(%#v) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestJSONValueEmptyPayload(t *testing.T) {
	// An empty base64 string is valid encoding of an empty upload;
	// it converts to zero-length bytes rather than passing through.
	got := jsonValue(map[string]any{"base64": "", "bytes": float64(0)})
	b, ok := got.([]byte)
	if !ok || len(b) != 0 {
		t.Errorf("jsonValue(empty payload) = %#v, want empty []byte", got)
	}
}

func TestJSONArgsConvertsTopLevelValues(t *testing.T) {
	got := jsonArgs(map[string]any{
		"name": "notes.txt",
		"data": map[string]any{"base64": "aGk=", "bytes": float64(2)},
	})
	want := map[string]any{"name": "notes.txt", "data": []byte("hi")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("jsonArgs = %#v, want %#v", got, want)
	}
}
