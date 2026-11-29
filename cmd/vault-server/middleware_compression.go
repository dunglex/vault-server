package main

import (
	"compress/gzip"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

type gzipJSONResponseWriter struct {
	http.ResponseWriter
	acceptsGzip bool
	status      int
	wroteHeader bool
	committed   bool
	gzipWriter  *gzip.Writer
	writeErr    error
}

func withGzipJSONResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		responseWriter := &gzipJSONResponseWriter{
			ResponseWriter: w,
			acceptsGzip:    acceptsGzipEncoding(r.Header.Values("Accept-Encoding")),
		}
		next.ServeHTTP(responseWriter, r)
		if err := responseWriter.finish(); err != nil {
			log.Printf("WARN: could not finish compressed API response: %v", err)
		}
	})
}

func acceptsGzipEncoding(values []string) bool {
	gzipQuality := -1.0
	wildcardQuality := -1.0
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			coding, parameters, _ := strings.Cut(strings.TrimSpace(item), ";")
			quality := encodingQuality(parameters)
			switch {
			case strings.EqualFold(strings.TrimSpace(coding), "gzip"):
				gzipQuality = quality
			case strings.TrimSpace(coding) == "*":
				wildcardQuality = quality
			}
		}
	}
	if gzipQuality >= 0 {
		return gzipQuality > 0
	}
	return wildcardQuality > 0
}

func encodingQuality(parameters string) float64 {
	for _, parameter := range strings.Split(parameters, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "q") {
			continue
		}
		quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || quality < 0 || quality > 1 {
			return 0
		}
		return quality
	}
	return 1
}

func (w *gzipJSONResponseWriter) WriteHeader(status int) {
	if w.wroteHeader || w.committed {
		return
	}
	w.status = status
	w.wroteHeader = true
}

func (w *gzipJSONResponseWriter) Write(body []byte) (int, error) {
	if err := w.commit(); err != nil {
		w.writeErr = err
		return 0, err
	}
	if w.gzipWriter != nil {
		written, err := w.gzipWriter.Write(body)
		if err != nil {
			w.writeErr = err
		}
		return written, err
	}
	written, err := w.ResponseWriter.Write(body)
	if err != nil {
		w.writeErr = err
	}
	return written, err
}

func (w *gzipJSONResponseWriter) Flush() {
	if err := w.commit(); err != nil {
		w.writeErr = err
		return
	}
	if w.gzipWriter != nil {
		if err := w.gzipWriter.Flush(); err != nil {
			w.writeErr = err
			return
		}
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *gzipJSONResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipJSONResponseWriter) commit() error {
	if w.committed {
		return nil
	}
	status := w.status
	if !w.wroteHeader {
		status = http.StatusOK
	}
	header := w.ResponseWriter.Header()
	if isJSONResponse(header.Get("Content-Type")) {
		addVaryHeader(header, "Accept-Encoding")
		if w.acceptsGzip &&
			statusAllowsBody(status) &&
			header.Get("Content-Encoding") == "" {
			gzipWriter, err := gzip.NewWriterLevel(w.ResponseWriter, gzip.BestSpeed)
			if err != nil {
				return err
			}
			w.gzipWriter = gzipWriter
			header.Set("Content-Encoding", "gzip")
			header.Del("Content-Length")
		}
	}
	w.ResponseWriter.WriteHeader(status)
	w.committed = true
	return nil
}

func (w *gzipJSONResponseWriter) finish() error {
	if w.writeErr != nil {
		return w.writeErr
	}
	if !w.committed {
		if w.wroteHeader {
			w.ResponseWriter.WriteHeader(w.status)
			w.committed = true
		}
		return nil
	}
	if w.gzipWriter != nil {
		return w.gzipWriter.Close()
	}
	return nil
}

func isJSONResponse(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"))
}

func statusAllowsBody(status int) bool {
	return (status < 100 || status >= 200) &&
		status != http.StatusNoContent &&
		status != http.StatusResetContent &&
		status != http.StatusNotModified
}

func addVaryHeader(header http.Header, value string) {
	for _, field := range header.Values("Vary") {
		for _, existing := range strings.Split(field, ",") {
			existing = strings.TrimSpace(existing)
			if existing == "*" || strings.EqualFold(existing, value) {
				return
			}
		}
	}
	header.Add("Vary", value)
}
