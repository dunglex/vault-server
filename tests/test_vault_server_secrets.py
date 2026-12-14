#!/usr/bin/env python3
from urllib.parse import urlencode

from test_common import ServerTest, assert_status, require


def check_browser_pagination(server, api_headers) -> None:
    paths = [
        "alpha",
        "alpha/nested/key",
        "alpha/nested/key-two",
        "alpha/nested-sibling/key",
        "alpha-archive/key",
        "beta/key",
    ]
    for path in paths:
        status, _ = server.client.json(
            "PUT",
            f"{server.https_url}/v1/secrets/{path}",
            data={"data": {"marker": "browser-test"}},
        )
        assert_status(200, status, "seed browser pagination path")

    def browse(**params):
        status, page = server.client.json(
            "GET", f"{server.https_url}/v1/secrets-browser?{urlencode(params)}"
        )
        assert_status(200, status, "query browser page")
        require(
            set(page) == {"mount", "groups", "group", "paths", "total", "limit", "offset", "q"},
            "preserve browser response fields",
        )
        return page

    page = browse(all="true", limit=10, offset=2)
    require(page["paths"] == sorted(paths)[2:] and page["total"] == 6, "paginate sorted paths")
    require(
        page["groups"] == [
            {"name": "alpha", "count": 4},
            {"name": "alpha-archive", "count": 1},
            {"name": "beta", "count": 1},
        ],
        "merge direct and descendant group counts without including siblings",
    )
    page = browse()
    require(page["group"] == "alpha" and page["total"] == 4, "default to first group")
    page = browse(group="alpha/nested")
    require(
        page["paths"] == ["alpha/nested/key", "alpha/nested/key-two"] and page["total"] == 2,
        "nested group excludes hyphenated sibling",
    )
    page = browse(all="true", q="NESTED/KEY", limit=10, offset=1)
    require(
        page["paths"] == ["alpha/nested/key-two"] and page["total"] == 2,
        "case-insensitive search is counted before pagination",
    )
    for query in ("%", "_"):
        page = browse(all="true", q=query)
        require(page["paths"] == [] and page["total"] == 0, "search does not treat SQL wildcards specially")
    page = browse(all="true", offset=99999)
    require(page["paths"] == [] and page["offset"] == 6, "clamp offset beyond end")
    page = browse(group="missing")
    require(page["paths"] == [] and page["total"] == 0, "missing group has no results")

    status, _ = server.client.request(
        "DELETE", f"{server.https_url}/v1/secrets/alpha/nested/key"
    )
    assert_status(200, status, "delete path from browser")
    page = browse(group="alpha/nested")
    require(page["total"] == 1 and page["groups"][0]["count"] == 3, "update browser counts after delete")
    status, _ = server.client.json(
        "POST",
        f"{server.https_url}/api/v1/kv/undelete/alpha/nested/key",
        headers=api_headers,
        data={"versions": [1]},
    )
    assert_status(204, status, "restore path to browser")
    page = browse(group="alpha/nested")
    require(page["total"] == 2 and page["groups"][0]["count"] == 4, "update browser counts after undelete")
    status, _ = server.client.json(
        "POST",
        f"{server.https_url}/api/v1/kv/destroy/alpha/nested/key",
        headers=api_headers,
        data={"versions": [1]},
    )
    assert_status(204, status, "destroy path in browser")
    page = browse(group="alpha/nested")
    require(page["paths"] == ["alpha/nested/key-two"] and page["total"] == 1, "exclude destroyed version")

    status, _ = server.client.json(
        "POST", f"{server.https_url}/v1/mounts", data={"name": "apps/team"}
    )
    assert_status(201, status, "create nested browser engine")
    status, _ = server.client.json(
        "PUT",
        f"{server.https_url}/v1/secrets/alpha/key?mount=apps/team",
        data={"data": {"marker": "other-engine"}},
    )
    assert_status(200, status, "seed nested browser engine")
    page = browse(mount="apps/team", all="true")
    require(
        page["paths"] == ["alpha/key"] and page["total"] == 1
        and page["groups"] == [{"name": "alpha", "count": 1}],
        "scope paths and counts to the selected nested engine",
    )


def main() -> None:
    with ServerTest(18224, 18225) as server:
        server.setup()
        server.login()

        status, _ = server.client.json(
            "PUT",
            f"{server.https_url}/v1/secrets/app/database",
            data={"data": {"username": "db-admin", "password": "db-password"}},
        )
        assert_status(200, status, "create secret with web cookie")
        _, paths = server.client.json("GET", f"{server.https_url}/v1/secrets")
        require("app/database" in paths, "secret list")
        print("PASS: list secrets with web cookie")

        _, body = server.client.json("GET", f"{server.https_url}/v1/secrets/app/database")
        require(body["data"] == {"username": "db-admin", "password": "db-password"}, "read secret")
        require(body["version"] == 1, "initial secret version")
        print("PASS: read secret with web cookie")
        status, _ = server.client.json(
            "PUT",
            f"{server.https_url}/v1/secrets/app/database",
            data={"data": {"username": "db-admin", "password": "rotated-password"}},
        )
        assert_status(200, status, "update secret with web cookie")
        _, body = server.client.json("GET", f"{server.https_url}/v1/secrets/app/database")
        require(body["data"]["password"] == "rotated-password" and body["version"] == 2, "updated secret")
        print("PASS: verify secret update")
        _, metadata = server.client.json(
            "GET", f"{server.https_url}/v1/secrets/app/database?metadata=true"
        )
        require(metadata["current_version"] == 2, "current secret version metadata")
        require([version["version"] for version in metadata["versions"]] == [2, 1], "version history")
        _, previous = server.client.json(
            "GET", f"{server.https_url}/v1/secrets/app/database?version=1"
        )
        require(previous["data"]["password"] == "db-password", "read previous secret version")
        print("PASS: inspect and read secret version history")

        api_token, _, _ = server.create_api_token("version-audit")
        api_headers = {"X-Vault-Token": api_token}
        status, api_write = server.client.json(
            "PUT",
            f"{server.https_url}/api/v1/kv/data/app/database",
            headers=api_headers,
            data={
                "data": {"username": "db-admin", "password": "api-password"},
                "options": {"cas": 2},
            },
        )
        assert_status(200, status, "write API secret version")
        require(api_write["data"]["version"] == 3, "API write version")
        status, api_read = server.client.json(
            "GET", f"{server.https_url}/api/v1/kv/data/app/database", headers=api_headers
        )
        assert_status(200, status, "read API secret version")
        require(api_read["data"]["metadata"]["version"] == 3, "API read version")
        status, _ = server.client.request(
            "DELETE", f"{server.https_url}/api/v1/kv/data/app/database", headers=api_headers
        )
        assert_status(204, status, "soft-delete API secret version")
        status, editor = server.client.request("GET", f"{server.https_url}/secret.html")
        assert_status(200, status, "serve secret editor")
        require(
            b'class="secret-editor-heading"' in editor and b'(current)' in editor,
            "secret name and version row",
        )
        status, _ = server.client.request("DELETE", f"{server.https_url}/v1/secrets/app/database")
        assert_status(200, status, "delete secret with web cookie")
        status, _ = server.client.request("GET", f"{server.https_url}/v1/secrets/app/database")
        assert_status(404, status, "confirm deleted secret is missing")

        status, page = server.client.request("GET", f"{server.https_url}/audits.html")
        assert_status(200, status, "serve canonical audit page")
        require(b'id="events"' in page, "audit page events table")
        require(b'href="/audits.html"' in page, "canonical audit navigation link")
        status, legacy_page = server.client.request("GET", f"{server.https_url}/audit.html")
        assert_status(200, status, "redirect legacy audit page URL")
        require(b'id="events"' in legacy_page, "legacy audit URL target")
        _, audit = server.client.json("GET", f"{server.https_url}/v1/audit?action=update&q=kv%2Fapp%2Fdatabase")
        require(any(e["action"] == "update" and e["resource"] == "kv/app/database" for e in audit["events"]), "filtered audit")
        require(
            any(e["source"] == "web" and e["detail"] == "version=2" for e in audit["events"])
            and any(e["source"] == "api" and e["detail"] == "version=3" for e in audit["events"]),
            "audit update versions for web and API",
        )
        _, reads = server.client.json(
            "GET", f"{server.https_url}/v1/audit?action=read&q=kv%2Fapp%2Fdatabase"
        )
        require(
            any(e["source"] == "web" and e["detail"] == "version=1" for e in reads["events"])
            and any(e["source"] == "api" and e["detail"] == "version=3" for e in reads["events"]),
            "audit read versions for web and API",
        )
        print("PASS: filter secret CRUD audit events")
        _, audit = server.client.json("GET", f"{server.https_url}/v1/audit")
        require(
            all(
                secret not in str(audit)
                for secret in ("db-password", "rotated-password", "api-password")
            ),
            "secret leaked into audit",
        )
        _, deleted = server.client.json("GET", f"{server.https_url}/v1/audit?action=delete")
        require(
            any(e["source"] == "web" and e["detail"] == "version=3" for e in deleted["events"])
            and any(e["source"] == "api" and e["detail"] == "version=3" for e in deleted["events"]),
            "audit delete versions for web and API",
        )
        print("PASS: audit delete versions")
        anonymous = __import__("test_common").HttpClient()
        status, _ = anonymous.request("GET", f"{server.https_url}/v1/audit")
        assert_status(401, status, "reject unauthenticated audit access")

        status, page = server.client.request("GET", f"{server.https_url}/secrets.html")
        assert_status(200, status, "serve secret browser")
        require(b'id="secret-list"' in page, "secret list")
        require(b'id="secret-groups"' in page, "metadata group filter")
        require(b'Metadata group' in page, "metadata group filter label")
        require(b"all:'true'" in page, "browse all secrets")
        require(b'href="/operators.html"' not in page, "hide operator navigation without the optional database")
        status, _ = server.client.request("GET", f"{server.https_url}/operators.html")
        assert_status(404, status, "keep operator management disabled without the optional database")
        _, browser = server.client.json("GET", f"{server.https_url}/v1/secrets-browser?group=app&limit=1&offset=0")
        require("groups" in browser, "browser response")
        print("PASS: ungrouped and paginated secret browser")
        check_browser_pagination(server, api_headers)


if __name__ == "__main__":
    main()
