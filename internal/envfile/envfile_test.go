package envfile

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := "# comment\n\nA=plain\nexport B=with spaces  \nC='single #not a comment'\nD=\"dq \\\"quoted\\\" \\n new\"\nE=trailing # a comment\nF=\nG=a=b=c\n  H  =  spaced  \n"
	got, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "plain", "B": "with spaces", "C": "single #not a comment", "D": "dq \"quoted\" \n new",
		"E": "trailing", "F": "", "G": "a=b=c", "H": "spaced"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for _, e := range got {
		if want[e.Key] != e.Value {
			t.Errorf("%s=%q want %q", e.Key, e.Value, want[e.Key])
		}
	}
	if got[0].Key != "A" || got[7].Key != "H" {
		t.Error("order must be preserved")
	}
}

func TestParseErrorsNameLinesNotContent(t *testing.T) {
	for _, in := range []string{
		"A=1\nnot a pair secretvalue123\n",
		"1BAD=x\n",
		"A='unterminated secretvalue123\n",
		"A=\"unterminated secretvalue123\n",
		"A=1\nA=2\n",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil {
			t.Errorf("expected error for %q", in)
			continue
		}
		if strings.Contains(err.Error(), "secretvalue123") || !strings.Contains(err.Error(), "line ") {
			t.Errorf("error must name a line, never content: %v", err)
		}
	}
}
