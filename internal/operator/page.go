package operator

import (
	"embed"
	"html/template"
	"io"
	"strings"
)

//go:embed operators.gohtml
var pageFiles embed.FS

var pageTemplate = template.Must(template.New("").Funcs(template.FuncMap{
	"appName": displayAppName,
}).ParseFS(pageFiles, "operators.gohtml"))

func displayAppName(value string) string {
	if strings.TrimSpace(value) == "" {
		return "Vault Server"
	}
	return value
}

func RenderPage(w io.Writer) error {
	return RenderPageWithOptions(w, false)
}

func RenderPageWithOptions(w io.Writer, hasBackup bool) error {
	return RenderPageWithBranding(w, hasBackup, "")
}

func RenderPageWithBranding(w io.Writer, hasBackup bool, appName string) error {
	return pageTemplate.ExecuteTemplate(w, "operators.gohtml", map[string]any{
		"IsAdmin":      true,
		"HasOperators": true,
		"HasBackup":    hasBackup,
		"AppName":      displayAppName(appName),
	})
}
