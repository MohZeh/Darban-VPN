//go:build linux

package linkd

import (
	"html"
	"regexp"
	"strconv"
	"strings"
)

// The blanks of Python's \s among the characters a header can hold, which reach this service as Latin-1.
const blank = `[\t\n\x{0b}\f\r \x{1c}-\x{1f}\x{85}\x{a0}]`

var langRE = regexp.MustCompile(`^` + blank + `*([A-Za-z]{1,8})(?:-[A-Za-z0-9]{1,8})*` + blank + `*(?:;` + blank +
	`*q` + blank + `*=` + blank + `*([0-9.]{1,5}))?` + blank + `*$`)

// latin1 is a header value as text: each byte is the character of that number.
func latin1(b string) string {
	var text strings.Builder
	text.Grow(len(b))
	for i := 0; i < len(b); i++ {
		text.WriteRune(rune(b[i]))
	}
	return text.String()
}

// language is Persian when the language the device prefers most is Persian, English otherwise. q=0 means "not
// this one".
func language(header string) string {
	best, bestQ := "en", 0.0
	// The first 20 count; the rest, if any, stays in one piece and is dropped.
	parts := strings.SplitN(header, ",", 21)
	if len(parts) > 20 {
		parts = parts[:20]
	}
	for _, part := range parts {
		match := langRE.FindStringSubmatch(latin1(part))
		if match == nil {
			continue
		}
		q := 1.0
		if match[2] != "" {
			var err error
			if q, err = strconv.ParseFloat(match[2], 64); err != nil {
				continue
			}
		}
		if q > bestQ {
			best, bestQ = strings.ToLower(match[1]), q
		}
	}
	if best == "fa" {
		return "fa"
	}
	return "en"
}

func device(agent string) string {
	agent = strings.ToLower(agent)
	switch {
	case strings.Contains(agent, "android"):
		return "android"
	case strings.Contains(agent, "iphone"), strings.Contains(agent, "ipad"):
		return "ios"
	}
	return "desktop"
}

func page(lang, body string) []byte {
	direction := "ltr"
	if lang == "fa" {
		direction = "rtl"
	}
	return []byte(`<!doctype html><html lang="` + lang + `" dir="` + direction + `"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="robots" content="noindex"><title>` + texts[lang]["title"] + `</title>` +
		`<style>` + style + `</style></head><body><main>` + body + `</main></body></html>`)
}

// gonePage is the same answer for used, expired and unknown links: it reveals nothing about any of them.
func gonePage(lang string) []byte {
	text := texts[lang]
	return page(lang, `<h1>`+text["gone_heading"]+`</h1><p>`+text["gone"]+`</p>`)
}

func linkPage(lang, agent, name, token string) []byte {
	text := texts[lang]
	app := apps[device(agent)]
	return page(lang, `<h1>`+strings.Replace(text["heading"], "{name}", html.EscapeString(name), 1)+`</h1>`+
		`<p>`+text["lasts"]+`</p><ol>`+
		`<li>`+strings.Replace(text["install"], "{app}", app, 1)+`</li>`+
		`<li>`+text["download"]+`</li>`+
		`<li>`+text["connect"]+`</li></ol>`+
		`<a class="button" href="/l/`+token+`/file">`+text["button"]+`</a>`+
		`<p class="small">`+text["private"]+`</p>`)
}
