package backup

import (
	"embed"
	"html/template"
	"io"
	"strings"
)

//go:embed backup.gohtml
var pageFiles embed.FS

var pageTemplate = template.Must(template.New("").Funcs(template.FuncMap{
	"appName": displayAppName,
}).ParseFS(pageFiles, "backup.gohtml"))

func displayAppName(value string) string {
	if strings.TrimSpace(value) == "" {
		return "Vault Server"
	}
	return value
}

func RenderPage(w io.Writer) error {
	return RenderPageWithOptions(w, false)
}

func RenderPageWithOptions(w io.Writer, hasOperators bool) error {
	return RenderPageWithBranding(w, hasOperators, "")
}

func RenderPageWithBranding(w io.Writer, hasOperators bool, appName string) error {
	return pageTemplate.ExecuteTemplate(w, "backup.gohtml", map[string]any{
		"IsAdmin":      true,
		"HasOperators": hasOperators,
		"HasBackup":    true,
		"AppName":      displayAppName(appName),
	})
}
