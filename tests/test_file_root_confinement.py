"""Tests for file path confinement in custom_nodes and file_upload MCP tools."""

import json
import os
import sys
from unittest.mock import patch

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

import main


class TestCustomNodesFileConfinement:
    """Path confinement tests for custom_nodes(info_type='extension_upsert')."""

    @patch("main.bloodhound_api")
    def test_relative_path_succeeds_with_default_cwd_root(
        self, api, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("BLOODHOUND_MCP_FILE_ROOT", raising=False)
        monkeypatch.chdir(tmp_path)
        payload = {"schema": {"name": "GitHub"}, "node_kinds": []}
        ext_file = tmp_path / "ext.json"
        ext_file.write_text(json.dumps(payload), encoding="utf-8")
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="ext.json",
            )
        )

        resolved = ext_file.resolve()
        assert result["info_type"] == "extension_upsert"
        assert result["data"]["source"] == {
            "type": "file",
            "path": str(resolved),
            "file_name": "ext.json",
            "file_size_bytes": resolved.stat().st_size,
        }
        assert result["data"]["result"] == {"data": {"id": 1}}
        api.opengraph_extensions.upsert_extension.assert_called_once_with(payload)

    @patch("main.bloodhound_api")
    def test_nested_relative_path_resolves_inside_env_root(
        self, api, tmp_path, monkeypatch
    ):
        cwd_dir = tmp_path / "cwd"
        cwd_dir.mkdir()
        root_dir = tmp_path / "allowed_root"
        schemas_dir = root_dir / "schemas"
        schemas_dir.mkdir(parents=True)
        payload = {"schema": {"name": "Okta"}, "node_kinds": []}
        ext_file = schemas_dir / "ext.json"
        ext_file.write_text(json.dumps(payload), encoding="utf-8")

        monkeypatch.chdir(cwd_dir)
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="schemas/ext.json",
            )
        )

        resolved = ext_file.resolve()
        assert result["info_type"] == "extension_upsert"
        assert result["data"]["source"]["type"] == "file"
        assert result["data"]["source"]["path"] == str(resolved)
        assert result["data"]["source"]["file_name"] == "ext.json"
        assert result["data"]["source"]["file_size_bytes"] == resolved.stat().st_size
        assert result["data"]["result"] == {"data": {"id": 1}}
        api.opengraph_extensions.upsert_extension.assert_called_once_with(payload)

    @patch("main.bloodhound_api")
    def test_dotdot_escape_is_rejected(self, api, tmp_path, monkeypatch):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        secret_file = tmp_path / "secret.json"
        secret_file.write_text(json.dumps({"secret": True}), encoding="utf-8")
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="../secret.json",
            )
        )

        assert "error" in result
        assert "traversal" in result["error"].lower() or "root" in result["error"].lower()
        api.opengraph_extensions.upsert_extension.assert_not_called()

    @patch("main.bloodhound_api")
    def test_absolute_path_outside_root_is_rejected(self, api, tmp_path, monkeypatch):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_file = tmp_path / "outside.json"
        outside_file.write_text(json.dumps({"schema": {}}), encoding="utf-8")
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path=str(outside_file),
            )
        )

        assert "error" in result
        assert "absolute" in result["error"].lower()
        api.opengraph_extensions.upsert_extension.assert_not_called()

    @patch("main.bloodhound_api")
    def test_symlink_escaping_root_is_rejected(self, api, tmp_path, monkeypatch):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_file = tmp_path / "outside.json"
        outside_file.write_text(json.dumps({"schema": {}}), encoding="utf-8")
        symlink_path = root_dir / "escape.json"
        os.symlink(outside_file, symlink_path)
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="escape.json",
            )
        )

        assert "error" in result
        assert "allowed file root" in result["error"].lower()
        api.opengraph_extensions.upsert_extension.assert_not_called()

    @patch("main.bloodhound_api")
    def test_missing_file_inside_root_returns_not_found_error(
        self, api, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(tmp_path))
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="does-not-exist.json",
            )
        )

        assert "error" in result
        assert "Extension file not found" in result["error"]
        api.opengraph_extensions.upsert_extension.assert_not_called()

    @patch("main.bloodhound_api")
    def test_non_json_file_inside_root_is_rejected(self, api, tmp_path, monkeypatch):
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(tmp_path))
        txt_file = tmp_path / "extension.txt"
        txt_file.write_text("{}", encoding="utf-8")
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="extension.txt",
            )
        )

        assert "error" in result
        assert "Extension file must be JSON" in result["error"]
        api.opengraph_extensions.upsert_extension.assert_not_called()

    @patch("main.bloodhound_api")
    def test_directory_inside_root_is_rejected(self, api, tmp_path, monkeypatch):
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(tmp_path))
        subdir = tmp_path / "not_a_file"
        subdir.mkdir()
        api.opengraph_extensions.upsert_extension.return_value = {"data": {"id": 1}}

        result = json.loads(
            main.custom_nodes(
                info_type="extension_upsert",
                extension_file_path="not_a_file",
            )
        )

        assert "error" in result
        assert "Extension path is not a file" in result["error"]
        api.opengraph_extensions.upsert_extension.assert_not_called()


class TestFileUploadConfinement:
    """Path confinement tests for file_upload(info_type='upload'|'upload_to_job')."""

    @patch("main.bloodhound_api")
    def test_upload_dotdot_escape_is_rejected(self, api, tmp_path, monkeypatch):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_zip = tmp_path / "secret.zip"
        outside_zip.write_bytes(b"PK\x03\x04secret")
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))

        result = json.loads(
            main.file_upload(info_type="upload", file_path="../secret.zip")
        )

        assert "error" in result
        assert "traversal" in result["error"].lower() or "root" in result["error"].lower()
        api.file_upload.upload_collection_file.assert_not_called()

    @patch("main.bloodhound_api")
    def test_upload_absolute_outside_root_is_rejected(
        self, api, tmp_path, monkeypatch
    ):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_zip = tmp_path / "outside.zip"
        outside_zip.write_bytes(b"PK\x03\x04outside")
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))

        result = json.loads(
            main.file_upload(info_type="upload", file_path=str(outside_zip))
        )

        assert "error" in result
        assert "absolute" in result["error"].lower()
        api.file_upload.upload_collection_file.assert_not_called()

    @patch("main.bloodhound_api")
    def test_upload_symlink_escaping_root_is_rejected(
        self, api, tmp_path, monkeypatch
    ):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_zip = tmp_path / "outside.zip"
        outside_zip.write_bytes(b"PK\x03\x04outside")
        symlink_path = root_dir / "escape.zip"
        os.symlink(outside_zip, symlink_path)
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))

        result = json.loads(
            main.file_upload(info_type="upload", file_path="escape.zip")
        )

        assert "error" in result
        assert "allowed file root" in result["error"].lower()
        api.file_upload.upload_collection_file.assert_not_called()

    @patch("main.bloodhound_api")
    def test_upload_relative_path_inside_root_succeeds(
        self, api, tmp_path, monkeypatch
    ):
        nested = tmp_path / "collections"
        nested.mkdir()
        zip_file = nested / "sharphound.zip"
        zip_file.write_bytes(b"PK\x03\x04fakezip")
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(tmp_path))
        expected = {"job_id": 1, "status": "upload_complete"}
        api.file_upload.upload_collection_file.return_value = expected

        result = json.loads(
            main.file_upload(
                info_type="upload", file_path="collections/sharphound.zip"
            )
        )

        assert result["data"] == expected
        api.file_upload.upload_collection_file.assert_called_once_with(
            str(zip_file.resolve())
        )

    @patch("main.bloodhound_api")
    def test_upload_to_job_dotdot_and_absolute_escape_rejected(
        self, api, tmp_path, monkeypatch
    ):
        root_dir = tmp_path / "allowed_root"
        root_dir.mkdir()
        outside_json = tmp_path / "secret.json"
        outside_json.write_bytes(b'{"data":[]}')
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(root_dir))

        dotdot_result = json.loads(
            main.file_upload(
                info_type="upload_to_job", job_id=7, file_path="../secret.json"
            )
        )
        abs_result = json.loads(
            main.file_upload(
                info_type="upload_to_job", job_id=7, file_path=str(outside_json)
            )
        )

        assert "error" in dotdot_result
        assert "error" in abs_result
        api.file_upload.upload_file.assert_not_called()

    @patch("main.bloodhound_api")
    def test_upload_to_job_relative_path_inside_root_succeeds(
        self, api, tmp_path, monkeypatch
    ):
        nested = tmp_path / "collections"
        nested.mkdir()
        json_file = nested / "users.json"
        file_bytes = b'{"data":[{"id":1}]}'
        json_file.write_bytes(file_bytes)
        monkeypatch.setenv("BLOODHOUND_MCP_FILE_ROOT", str(tmp_path))

        api.file_upload._validate_file.return_value = None
        api.file_upload._content_type_for_name.return_value = "application/json"
        api.file_upload.upload_file.return_value = None

        result = json.loads(
            main.file_upload(
                info_type="upload_to_job",
                job_id=9,
                file_path="collections/users.json",
            )
        )

        assert result["data"] == {
            "job_id": 9,
            "file_name": "users.json",
            "file_size_bytes": len(file_bytes),
            "content_type": "application/json",
            "status": "uploaded",
        }
        api.file_upload.upload_file.assert_called_once_with(
            9, file_bytes, "application/json", file_name="users.json"
        )
