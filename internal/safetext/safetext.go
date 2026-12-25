// Package safetext prepares text that strangers chose, such as application
// names, for places where people read it.
package safetext

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// hidden holds characters that cannot be seen or that change the direction of
// the text around them. web/src/text.tsx has the same set.
var hidden = []*unicode.RangeTable{unicode.Cc, unicode.Cf, unicode.Co, unicode.Z,
	unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector,
	{R16: []unicode.Range16{{Lo: 0x2800, Hi: 0x2800, Stride: 1}}}} // a blank braille pattern

// Hidden reports whether a reader cannot see r. An ordinary space is not hidden.
func Hidden(r rune) bool { return r != ' ' && unicode.In(r, hidden...) }

// Visible replaces each hidden character with its code, such as [U+202E].
func Visible(s string) string {
	if !strings.ContainsFunc(s, Hidden) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if Hidden(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// formula matches text that a spreadsheet would calculate. A semicolon starts a
// new cell in countries that write decimals with a comma, even though the file
// uses commas.
var formula = regexp.MustCompile(`(^|;)( *["']*)([=+\-@＝＋－＠])`)

// Cell makes text safe for a CSV file that a person opens in a spreadsheet: an
// apostrophe in front of whatever would start a formula, and nothing hidden.
func Cell(s string) string {
	return formula.ReplaceAllString(Visible(s), "$1'$2$3")
}
