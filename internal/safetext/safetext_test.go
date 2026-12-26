package safetext

import "testing"

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"Payroll export":           "Payroll export",
		"Zażółć 給与 الرواتب":        "Zażółć 給与 الرواتب",
		"Pay\u202Eroll":            "Pay[U+202E]roll",
		"Pay\u200Broll\u00A0":      "Pay[U+200B]roll[U+00A0]",
		"a\nb\tc\x00":              "a[U+000A]b[U+0009]c[U+0000]",
		"\u3164\u2800\uFE0F\u2066": "[U+3164][U+2800][U+FE0F][U+2066]",
		"\U000E0041":               "[U+E0041]",
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCell(t *testing.T) {
	for in, want := range map[string]string{
		"nightly job":            "nightly job",
		"CN=warehouse-sync":      "CN=warehouse-sync",
		"a - b; c":               "a - b; c",
		`=HYPERLINK("http://x")`: `'=HYPERLINK("http://x")`,
		"+1":                     "'+1",
		"-1":                     "'-1",
		"@SUM(1)":                "'@SUM(1)",
		"  =1+1":                 "'  =1+1",
		"＝1+1":                   "'＝1+1",
		"\t=1+1":                 "[U+0009]=1+1",
		"\r\n=1+1":               "[U+000D][U+000A]=1+1",
		"\u200B=1":               "[U+200B]=1",
		"Payroll;=1+1":           "Payroll;'=1+1",
		`x; "=1+1`:               `x;' "=1+1`,
	} {
		if got := Cell(in); got != want {
			t.Errorf("Cell(%q) = %q, want %q", in, got, want)
		}
	}
}
