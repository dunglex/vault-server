#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor
import json

from test_common import HttpClient, ServerTest, assert_status, require


def main() -> None:
    with ServerTest(18230, 18231) as server:
        server.setup()
        server.login()
        token, _, _ = server.create_api_token("kv-compatibility")
        headers = {"X-Vault-Token": token}
        base = f"{server.https_url}/api/v1/kv"

        status, body = HttpClient().json(
            "GET", f"{base}/data/compatibility/database"
        )
        assert_status(401, status, "reject anonymous KV read")
        require(
            body.get("errors") or body.get("error"),
            "anonymous read must return an error envelope",
        )

        status, body = server.client.json(
            "PUT",
            f"{base}/data/compatibility/database",
            headers=headers,
            data={
                "data": {"username": "db-user", "password": "first"},
                "options": {"cas": 0},
            },
        )
        assert_status(200, status, "create KV v2 secret with CAS zero")
        require(body == {"data": {"version": 1}}, "KV v2 create response envelope")

        status, _ = server.client.json(
            "PUT",
            f"{base}/data/compatibility/database",
            headers=headers,
            data={"data": {"password": "must-not-write"}, "options": {"cas": 0}},
        )
        assert_status(409, status, "reject stale CAS zero update")
        status, _ = server.client.json(
            "PUT",
            f"{base}/data/compatibility/database",
            headers=headers,
            data={"data": {"password": "must-not-write"}, "options": {"cas": 9}},
        )
        assert_status(409, status, "reject stale nonzero CAS update")
        status, body = server.client.json(
            "PUT",
            f"{base}/data/compatibility/database",
            headers=headers,
            data={
                "data": {"username": "db-user", "password": "second"},
                "options": {"cas": 1},
            },
        )
        assert_status(200, status, "update KV v2 secret with current CAS")
        require(body == {"data": {"version": 2}}, "KV v2 update response envelope")

        status, body = server.client.json(
            "GET", f"{base}/data/compatibility/database", headers=headers
        )
        assert_status(200, status, "read current KV v2 secret")
        require(body["data"]["data"] == {"username": "db-user", "password": "second"}, "current secret data")
        require(body["data"]["metadata"]["version"] == 2, "current secret version")
        require(body["data"]["metadata"]["created_time"], "current version creation time")
        require(body["data"]["metadata"]["destroyed"] is False, "current version destroyed flag")

        status, body = server.client.json(
            "GET",
            f"{base}/data/compatibility/database?version=1",
            headers=headers,
        )
        assert_status(200, status, "read historical KV v2 version")
        require(body["data"]["data"]["password"] == "first", "historical secret data")
        require(body["data"]["metadata"]["version"] == 1, "historical response version")
        status, metadata = server.client.json(
            "GET", f"{base}/metadata/compatibility/database", headers=headers
        )
        assert_status(200, status, "read KV v2 metadata")
        require(metadata["data"]["current_version"] == 2, "metadata current version")
        require(metadata["data"]["created_time"] and metadata["data"]["updated_time"], "metadata timestamps")
        require(
            list(metadata["data"]["versions"]) == ["1", "2"],
            "metadata version map",
        )
        require(
            metadata["data"]["versions"]["2"]["destroyed"] is False
            and metadata["data"]["versions"]["2"]["deletion_time"] == "",
            "active version metadata",
        )

        status, listing = server.client.json(
            "GET", f"{base}/metadata", headers=headers
        )
        assert_status(200, status, "list KV v2 root metadata with GET")
        require(listing == {"data": {"keys": ["compatibility/"]}}, "root metadata listing")
        status, listing = server.client.json(
            "LIST", f"{base}/metadata/compatibility", headers=headers
        )
        assert_status(200, status, "list nested KV v2 metadata with LIST")
        require(listing == {"data": {"keys": ["database"]}}, "nested metadata listing")

        status, _ = server.client.request(
            "DELETE", f"{base}/data/compatibility/database", headers=headers
        )
        assert_status(204, status, "soft-delete current KV v2 version")
        status, _ = server.client.request(
            "GET", f"{base}/data/compatibility/database", headers=headers
        )
        assert_status(404, status, "current deleted version is not readable")
        status, body = server.client.json(
            "GET", f"{base}/metadata/compatibility/database", headers=headers
        )
        assert_status(200, status, "inspect metadata after soft delete")
        require(body["data"]["versions"]["2"]["deletion_time"], "soft-delete metadata")

        status, _ = server.client.json(
            "POST",
            f"{base}/undelete/compatibility/database",
            headers=headers,
            data={"versions": [2, 2]},
        )
        assert_status(204, status, "undelete duplicate version selection")
        status, restored = server.client.json(
            "GET", f"{base}/data/compatibility/database", headers=headers
        )
        assert_status(200, status, "read restored current version")
        require(restored["data"]["data"]["password"] == "second", "restored secret data")

        status, _ = server.client.json(
            "POST",
            f"{base}/delete/compatibility/database",
            headers=headers,
            data={"versions": [1]},
        )
        assert_status(204, status, "soft-delete historical version")
        status, _ = server.client.request(
            "GET", f"{base}/data/compatibility/database?version=1", headers=headers
        )
        assert_status(404, status, "historical deleted version is not readable")
        status, _ = server.client.json(
            "POST",
            f"{base}/undelete/compatibility/database",
            headers=headers,
            data={"versions": [1]},
        )
        assert_status(204, status, "undelete historical version")

        status, _ = server.client.json(
            "POST",
            f"{base}/destroy/compatibility/database",
            headers=headers,
            data={"versions": [1]},
        )
        assert_status(204, status, "destroy historical version")
        status, _ = server.client.request(
            "GET", f"{base}/data/compatibility/database?version=1", headers=headers
        )
        assert_status(404, status, "destroyed version is not readable")
        status, metadata = server.client.json(
            "GET", f"{base}/metadata/compatibility/database", headers=headers
        )
        assert_status(200, status, "inspect destroyed version metadata")
        require(
            metadata["data"]["versions"]["1"]["destroyed"] is True,
            "destroyed metadata flag",
        )

        status, _ = server.client.json(
            "POST",
            f"{base}/data/edges/post",
            headers=headers,
            data={"data": {"method": "post", "preserved": True}},
        )
        assert_status(200, status, "accept POST as KV v2 update")
        status, patched = server.client.json(
            "PATCH",
            f"{base}/data/edges/post",
            headers=headers,
            data={"data": {"method": "patch", "added": 3}},
        )
        assert_status(200, status, "patch a current KV v2 secret")
        require(patched == {"data": {"version": 2}}, "KV v2 patch response")
        status, patched = server.client.json(
            "GET", f"{base}/data/edges/post", headers=headers
        )
        assert_status(200, status, "read patched KV v2 secret")
        require(
            patched["data"]["data"]
            == {"method": "patch", "preserved": True, "added": 3},
            "patch preserves unspecified top-level keys",
        )

        status, body = server.client.json(
            "PATCH",
            f"{base}/data/edges/missing",
            headers=headers,
            data={"data": {"value": "missing"}},
        )
        assert_status(400, status, "reject patching a nonexistent current secret")
        require(body.get("errors") or body.get("error"), "patch error envelope")

        status, missing = server.client.json(
            "GET", f"{base}/data/edges/does-not-exist", headers=headers
        )
        assert_status(404, status, "read nonexistent KV v2 secret")
        require(missing.get("errors"), "Vault-style not-found error envelope")
        status, missing = server.client.json(
            "GET", f"{base}/metadata/edges/does-not-exist", headers=headers
        )
        assert_status(404, status, "read nonexistent KV v2 metadata")
        require(missing.get("errors"), "Vault-style metadata error envelope")
        for version in ("0", "-1", "not-a-number"):
            status, _ = server.client.json(
                "GET",
                f"{base}/data/compatibility/database?version={version}",
                headers=headers,
            )
            assert_status(400, status, f"reject invalid read version {version}")
        status, _ = server.client.json(
            "GET",
            f"{base}/data/compatibility/database?version=999999",
            headers=headers,
        )
        assert_status(404, status, "reject nonexistent read version")

        status, _ = server.client.request(
            "PUT",
            f"{base}/data/edges/malformed",
            headers={**headers, "Content-Type": "application/json"},
            data=b'{"data": {"value": "one"} {"data": "two"}',
        )
        assert_status(400, status, "reject malformed JSON")
        status, _ = server.client.request(
            "PUT",
            f"{base}/data/edges/trailing-json",
            headers={**headers, "Content-Type": "application/json"},
            data=b'{"data":{"value":"one"}} {}',
        )
        assert_status(400, status, "reject multiple JSON values")
        for payload in ({}, {"data": None}, {"options": {"cas": 0}}):
            status, _ = server.client.json(
                "PUT",
                f"{base}/data/edges/missing-data",
                headers=headers,
                data=payload,
            )
            assert_status(400, status, "reject request without secret data")

        max_segment_path = "a" * 127
        status, _ = server.client.json(
            "PUT",
            f"{base}/data/edges/{max_segment_path}",
            headers=headers,
            data={"data": {"accepted": True}},
        )
        assert_status(200, status, "accept maximum-length path segment")
        for invalid_path in (
            "edges/" + "a" * 128,
            "edges//empty",
            "edges/under_score",
            "edges/unicode-%C3%A9",
        ):
            status, _ = server.client.json(
                "GET", f"{base}/data/{invalid_path}", headers=headers
            )
            assert_status(400, status, f"reject invalid path {invalid_path!r}")

        status, created = server.client.json(
            "PUT",
            f"{base}/data/edges/concurrent",
            headers=headers,
            data={"data": {"winner": 0}, "options": {"cas": 0}},
        )
        assert_status(200, status, "create concurrent CAS target")
        require(created["data"]["version"] == 1, "concurrent CAS initial version")

        def update_concurrently(index: int):
            client = HttpClient()
            return client.request(
                "PUT",
                f"{base}/data/edges/concurrent",
                headers=headers,
                data=json.dumps(
                    {"data": {"winner": index}, "options": {"cas": 1}}
                ).encode(),
            )[0]

        with ThreadPoolExecutor(max_workers=8) as executor:
            statuses = list(executor.map(update_concurrently, range(8)))
        require(
            statuses.count(200) == 1 and statuses.count(409) == 7,
            f"concurrent CAS results must contain one winner: {statuses}",
        )
        status, concurrent = server.client.json(
            "GET", f"{base}/data/edges/concurrent", headers=headers
        )
        assert_status(200, status, "read concurrent CAS winner")
        require(
            concurrent["data"]["metadata"]["version"] == 2,
            "concurrent CAS creates exactly one new version",
        )
        print("PASS: enforce CAS atomically under concurrent writes")

        status, _ = server.client.request(
            "DELETE", f"{base}/data/edges/does-not-exist", headers=headers
        )
        assert_status(204, status, "idempotently delete nonexistent secret")
        for operation in ("delete", "undelete", "destroy"):
            status, _ = server.client.json(
                "POST",
                f"{base}/{operation}/edges/does-not-exist",
                headers=headers,
                data={"versions": [1, 2]},
            )
            assert_status(204, status, f"idempotently {operation} nonexistent versions")

        status, _ = server.client.json(
            "POST",
            f"{base}/delete/compatibility/database",
            headers=headers,
            data={"versions": []},
        )
        assert_status(400, status, "reject empty version selection")
        status, _ = server.client.json(
            "POST",
            f"{base}/delete/compatibility/database",
            headers=headers,
            data={"versions": [0]},
        )
        assert_status(400, status, "reject nonpositive version")
        status, _ = server.client.json(
            "PUT",
            f"{base}/data/compatibility/database",
            headers=headers,
            data={"data": {}, "options": {"cas": -1}},
        )
        assert_status(400, status, "reject negative CAS")
        status, _ = server.client.json(
            "GET", f"{base}/data/invalid_path", headers=headers
        )
        assert_status(400, status, "reject invalid secret path")

        status, verification = server.client.json(
            "GET", f"{server.https_url}/v1/audit/verify"
        )
        assert_status(200, status, "verify audit chain after KV compatibility flow")
        require(verification["valid"] is True, "KV operations produced a valid audit chain")
        require(verification["record_count"] > 0, "KV operations were audited")


if __name__ == "__main__":
    main()
