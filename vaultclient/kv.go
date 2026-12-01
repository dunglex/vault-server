package vaultclient

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

type KV struct {
	client *Client
	mount  string
}

func (k KV) Read(ctx context.Context, path string) (*Response, error) {
	return k.client.Read(ctx, k.dataPath(path))
}

func (k KV) Write(ctx context.Context, path string, data map[string]any, cas *int64) (*Response, error) {
	body := map[string]any{"data": data}
	if cas != nil {
		body["options"] = map[string]any{"cas": *cas}
	}
	return k.client.Write(ctx, k.dataPath(path), body)
}

func (k KV) Patch(ctx context.Context, path string, data map[string]any, cas *int64) (*Response, error) {
	body := map[string]any{"data": data}
	if cas != nil {
		body["options"] = map[string]any{"cas": *cas}
	}
	return k.client.Patch(ctx, k.dataPath(path), body)
}

func (k KV) Metadata(ctx context.Context, path string) (*Response, error) {
	return k.client.Read(ctx, k.metadataPath(path))
}

func (k KV) List(ctx context.Context, path string) (*Response, error) {
	return k.client.List(ctx, k.metadataPath(path))
}

func (k KV) Delete(ctx context.Context, path string) error {
	return k.client.Delete(ctx, k.dataPath(path))
}

func (k KV) ChangeVersions(ctx context.Context, operation, path string, versions []int64) error {
	switch operation {
	case "delete", "undelete", "destroy":
	default:
		return fmt.Errorf("unsupported KV version operation %q", operation)
	}
	_, err := k.client.Do(ctx, http.MethodPost, k.operationPath(operation, path), map[string]any{
		"versions": versions,
	}, false)
	return err
}

func (k KV) DeleteVersions(ctx context.Context, path string, versions ...int64) error {
	return k.ChangeVersions(ctx, "delete", path, versions)
}

func (k KV) Undelete(ctx context.Context, path string, versions ...int64) error {
	return k.ChangeVersions(ctx, "undelete", path, versions)
}

func (k KV) Destroy(ctx context.Context, path string, versions ...int64) error {
	return k.ChangeVersions(ctx, "destroy", path, versions)
}

func (k KV) dataPath(path string) string {
	return k.mount + "/data/" + strings.Trim(path, "/")
}

func (k KV) metadataPath(path string) string {
	return k.mount + "/metadata/" + strings.Trim(path, "/")
}

func (k KV) operationPath(operation, path string) string {
	return k.mount + "/" + operation + "/" + strings.Trim(path, "/")
}
