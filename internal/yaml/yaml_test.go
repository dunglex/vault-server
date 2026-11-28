package yaml

import (
	"reflect"
	"testing"
)

func TestMarshalUnmarshalRoundTrip(t *testing.T) {
	input := map[string]any{
		"name":    "vault",
		"enabled": true,
		"ports":   []any{8200, 8201},
	}
	encoded, err := Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var output map[string]any
	if err := Unmarshal(encoded, &output); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(output, input) {
		t.Fatalf("round trip = %#v", output)
	}
}
