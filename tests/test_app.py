import io
import re
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from itsdangerous import URLSafeTimedSerializer

from app import create_app, generate_totp_code
from extensions import db_session, sqlalchemy_database_uri
from storage import LocalStorage


class MemoryStorage:
    def __init__(self):
        self.objects = {}

    def upload(self, path, data):
        self.objects[path] = data

    def download(self, path):
        return self.objects[path]

    def delete(self, path):
        del self.objects[path]


class AirspaceAppTests(unittest.TestCase):
    def setUp(self):
        self.storage = MemoryStorage()
        self.app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-session-secret",
                "DATA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "MAX_CONTENT_LENGTH": 1024 * 1024,
            },
            storage_client=self.storage,
        )
        self.client = self.app.test_client()
        self._register("owner@example.com")

    def _register(self, email):
        return self.client.post(
            "/register",
            data={"email": email, "password": "a-strong-test-password"},
            follow_redirects=True,
        )

    def test_dashboard_heading_is_secure_storage_system(self):
        response = self.client.get("/vault")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<title>My vault", response.data)
        self.assertIn(b"<h1>Secure Storage System</h1>", response.data)
        self.assertNotIn(b"<h1>Your vault", response.data)

    def test_homepage_explains_password_authentication_and_encryption(self):
        self.client.post("/logout")
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"A secure cloud storage system lets you", response.data)
        self.assertIn(b"upload, download and access your files", response.data)
        self.assertIn(b"Strong password protection", response.data)
        self.assertIn(b"Authentication protects your account.", response.data)
        self.assertIn(b"Files are encrypted before the app sends them to storage", response.data)
        self.assertIn(b"Anywhere access requires an internet-accessible deployment", response.data)

    def test_health_check_confirms_database_connection(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"status": "ok"})

    def test_postgres_urls_use_psycopg_driver(self):
        self.assertEqual(
            sqlalchemy_database_uri("postgres://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )
        self.assertEqual(
            sqlalchemy_database_uri("postgresql://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )
        self.assertEqual(
            sqlalchemy_database_uri("sqlite:///airspace.db"),
            "sqlite:///airspace.db",
        )

    def test_totp_matches_rfc_6238_sha1_vector(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

        self.assertEqual(generate_totp_code(secret, timestamp=59), "287082")

    def test_two_factor_setup_enable_and_login_challenge(self):
        from app import generate_totp_code
        from extensions import db_session
        from models import User, UserSecurity
        from sqlalchemy import select

        setup = self.client.post("/security/two-factor/setup", follow_redirects=True)
        self.assertEqual(setup.status_code, 200)
        self.assertIn(b"Authenticator setup key", setup.data)

        with self.app.app_context():
            user = db_session.scalar(select(User).where(User.email == "owner@example.com"))
            security = db_session.get(UserSecurity, user.id)
            secret = Fernet(self.app.config["DATA_ENCRYPTION_KEY"].encode()).decrypt(
                security.totp_secret.encode()
            ).decode()
            self.assertFalse(security.totp_enabled)

        code = generate_totp_code(secret)
        enabled = self.client.post(
            "/security/two-factor/enable",
            data={"code": code},
            follow_redirects=True,
        )
        self.assertIn(b"Two-factor authentication is now enabled.", enabled.data)

        self.client.post("/logout")
        password_login = self.client.post(
            "/login",
            data={"email": "owner@example.com", "password": "a-strong-test-password"},
        )
        self.assertEqual(password_login.status_code, 302)
        self.assertIn("/two-factor", password_login.headers["Location"])
        self.assertEqual(self.client.get("/vault").status_code, 302)

        verified = self.client.post(
            "/two-factor",
            data={"code": generate_totp_code(secret)},
        )
        self.assertEqual(verified.status_code, 302)
        self.assertIn("/vault", verified.headers["Location"])
        self.assertEqual(self.client.get("/vault").status_code, 200)

        rejected = self.client.post(
            "/security/two-factor/disable",
            data={"password": "wrong-password", "code": generate_totp_code(secret)},
            follow_redirects=True,
        )
        self.assertIn(b"The password or authenticator code is incorrect.", rejected.data)
        disabled = self.client.post(
            "/security/two-factor/disable",
            data={
                "password": "a-strong-test-password",
                "code": generate_totp_code(secret),
            },
            follow_redirects=True,
        )
        self.assertIn(b"Two-factor authentication has been disabled.", disabled.data)

    def test_invalid_second_factor_is_limited_and_security_events_are_account_scoped(self):
        from app import generate_totp_code
        from extensions import db_session
        from models import User, UserSecurity
        from sqlalchemy import select

        self.client.post("/security/two-factor/setup")
        with self.app.app_context():
            user = db_session.scalar(select(User).where(User.email == "owner@example.com"))
            security = db_session.get(UserSecurity, user.id)
            secret = Fernet(self.app.config["DATA_ENCRYPTION_KEY"].encode()).decrypt(
                security.totp_secret.encode()
            ).decode()
        self.client.post(
            "/security/two-factor/enable",
            data={"code": generate_totp_code(secret)},
        )
        self.client.post("/logout")
        self.client.post(
            "/login",
            data={"email": "owner@example.com", "password": "a-strong-test-password"},
        )
        for _ in range(5):
            response = self.client.post("/two-factor", data={"code": "000000"}, follow_redirects=True)
        self.assertIn(b"locked for 15 minutes.", response.data)
        self.assertEqual(self.client.get("/vault").status_code, 302)
        locked_login = self.client.post(
            "/login",
            data={"email": "owner@example.com", "password": "a-strong-test-password"},
            follow_redirects=True,
        )
        self.assertIn(b"temporarily locked.", locked_login.data)

        with self.app.app_context():
            user = db_session.scalar(select(User).where(User.email == "owner@example.com"))
            db_session.get(UserSecurity, user.id).totp_enabled = False
            db_session.commit()
            from models import UserSecurityThrottle

            self.assertIsNotNone(db_session.get(UserSecurityThrottle, user.id).locked_until)
        self.client.post("/login", data={"email": "owner@example.com", "password": "wrong-password"})
        self.client.post(
            "/login",
            data={"email": "owner@example.com", "password": "a-strong-test-password"},
        )
        activity = self.client.get("/security")
        self.assertIn(b"Two Factor Failed", activity.data)
        self.assertIn(b"Sign In Failed", activity.data)
        self.client.post("/logout")
        self._register("second@example.com")
        other_activity = self.client.get("/security")
        self.assertNotIn(b"Sign In Failed", other_activity.data)

    def test_security_settings_require_login_and_show_email_alert_configuration(self):
        self.client.post("/logout")
        self.assertEqual(self.client.get("/security").status_code, 302)

        self._register("second@example.com")
        response = self.client.get("/security")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sign-in email alerts", response.data)
        self.assertIn(b"SMTP NOT CONFIGURED", response.data)
        self.assertIn(b"Recent security activity", response.data)

    def test_upload_is_encrypted_then_downloads_as_original(self):
        response = self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"private report contents"), "report.txt")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"1 file encrypted and uploaded securely.", response.data)
        self.assertEqual(len(self.storage.objects), 1)
        stored_contents = next(iter(self.storage.objects.values()))
        self.assertNotEqual(stored_contents, b"private report contents")

        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import StoredFile

            file_record = db_session.scalar(select(StoredFile))
            file_id = file_record.id

        downloaded = self.client.get(f"/files/{file_id}/download")
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.data, b"private report contents")
        self.assertEqual(downloaded.mimetype, "application/octet-stream")

    def test_multiple_arbitrary_and_empty_files_are_encrypted_and_uploaded(self):
        files = [
            (io.BytesIO(b"unknown format"), "backup.unknownext"),
            (io.BytesIO(b"no extension content"), "LICENSE"),
            (io.BytesIO(b""), "空ファイル.bin"),
        ]
        response = self.client.post(
            "/files/upload",
            data={"files": files},
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"3 files encrypted and uploaded securely.", response.data)
        self.assertEqual(len(self.storage.objects), 3)
        self.assertNotIn(b"unknown format", self.storage.objects.values())
        self.assertNotIn(b"no extension content", self.storage.objects.values())

        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import StoredFile

            records = [
                (record.original_name, record.id)
                for record in db_session.scalars(select(StoredFile)).all()
            ]

        downloaded_files = {
            filename: self.client.get(f"/files/{file_id}/download").data
            for filename, file_id in records
        }
        self.assertEqual(downloaded_files["backup.unknownext"], b"unknown format")
        self.assertEqual(downloaded_files["LICENSE"], b"no extension content")
        self.assertEqual(downloaded_files["空ファイル.bin"], b"")

    def test_image_and_video_formats_upload_and_download(self):
        files = [
            (io.BytesIO(b"jpeg-image"), "photo.jpg"),
            (io.BytesIO(b"heic-image"), "photo.heic"),
            (io.BytesIO(b"svg-image"), "graphic.svg"),
            (io.BytesIO(b"mp4-video"), "clip.mp4"),
            (io.BytesIO(b"quicktime-video"), "clip.mov"),
            (io.BytesIO(b"matroska-video"), "clip.mkv"),
            (io.BytesIO(b"webm-video"), "clip.webm"),
        ]
        response = self.client.post(
            "/files/upload",
            data={"files": files},
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"7 files encrypted and uploaded securely.", response.data)
        self.assertIn(b"Images: JPG, PNG, GIF, WebP, SVG, HEIC, TIFF", response.data)
        self.assertIn(b"Videos: MP4, MOV, AVI, MKV, WebM, 3GP", response.data)
        self.assertEqual(len(self.storage.objects), 7)

        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import StoredFile

            records = [
                (record.original_name, record.id)
                for record in db_session.scalars(select(StoredFile)).all()
            ]

        downloads = {
            name: self.client.get(f"/files/{file_id}/download").data
            for name, file_id in records
        }
        self.assertEqual(downloads["photo.jpg"], b"jpeg-image")
        self.assertEqual(downloads["photo.heic"], b"heic-image")
        self.assertEqual(downloads["graphic.svg"], b"svg-image")
        self.assertEqual(downloads["clip.mp4"], b"mp4-video")
        self.assertEqual(downloads["clip.mov"], b"quicktime-video")
        self.assertEqual(downloads["clip.mkv"], b"matroska-video")
        self.assertEqual(downloads["clip.webm"], b"webm-video")

    def test_too_many_files_are_rejected_without_upload(self):
        self.app.config["MAX_UPLOAD_FILES"] = 2
        response = self.client.post(
            "/files/upload",
            data={
                "files": [
                    (io.BytesIO(b"one"), "one.bin"),
                    (io.BytesIO(b"two"), "two.bin"),
                    (io.BytesIO(b"three"), "three.bin"),
                ]
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertIn(b"Choose no more than 2 files at a time.", response.data)
        self.assertFalse(self.storage.objects)

    def test_file_over_individual_size_limit_is_rejected(self):
        self.app.config["MAX_FILE_SIZE"] = 3
        self.app.config["MAX_UPLOAD_MB"] = 1
        response = self.client.post(
            "/files/upload",
            data={"files": [(io.BytesIO(b"four"), "large.anything")]},
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertIn(b"file exceeds the 1 MB per-file limit", response.data)
        self.assertFalse(self.storage.objects)

    def test_local_storage_round_trip_and_path_traversal_guard(self):
        with tempfile.TemporaryDirectory() as root:
            storage = LocalStorage(root)
            storage.upload("4f/abc.enc", b"ciphertext")

            self.assertEqual(storage.download("4f/abc.enc"), b"ciphertext")
            with self.assertRaises(ValueError):
                storage.download("../outside.enc")

            storage.delete("4f/abc.enc")
            with self.assertRaises(FileNotFoundError):
                storage.download("4f/abc.enc")

    def test_local_backend_upload_encrypts_downloads_and_deletes_file(self):
        with tempfile.TemporaryDirectory() as root:
            app = create_app(
                {
                    "TESTING": True,
                    "WTF_CSRF_ENABLED": False,
                    "SECRET_KEY": "local-backend-test-secret",
                    "DATA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
                    "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                    "STORAGE_BACKEND": "local",
                    "LOCAL_STORAGE_PATH": root,
                    "MAX_CONTENT_LENGTH": 1024 * 1024,
                }
            )
            client = app.test_client()
            registration = client.post(
                "/register",
                data={
                    "email": "local-demo@example.com",
                    "password": "a-strong-test-password",
                },
            )
            self.assertEqual(registration.status_code, 302)
            uploaded = client.post(
                "/files/upload",
                data={"files": [(io.BytesIO(b"offline upload"), "my-file.unknown")]},
                content_type="multipart/form-data",
                follow_redirects=True,
            )
            self.assertEqual(uploaded.status_code, 200)
            self.assertIn(b"1 file encrypted and uploaded securely.", uploaded.data)

            with app.app_context():
                from sqlalchemy import select

                from extensions import db_session
                from models import StoredFile

                stored = db_session.scalar(select(StoredFile))
                file_id = stored.id
                local_path = LocalStorage(root)._object_path(stored.storage_path)
                self.assertNotEqual(local_path.read_bytes(), b"offline upload")

            downloaded = client.get(f"/files/{file_id}/download")
            self.assertEqual(downloaded.data, b"offline upload")
            deleted = client.post(f"/files/{file_id}/delete", follow_redirects=True)
            self.assertIn(b"File moved to the recycle bin.", deleted.data)
            self.assertTrue(local_path.exists())
            recycled = client.get("/recycle-bin")
            self.assertIn(b"my-file.unknown", recycled.data)
            restored = client.post(
                f"/recycle-bin/{file_id}/restore",
                follow_redirects=True,
            )
            self.assertIn(b"File restored to your vault.", restored.data)
            self.assertEqual(client.get(f"/files/{file_id}/download").data, b"offline upload")
            client.post(f"/files/{file_id}/delete")
            deleted_forever = client.post(
                f"/recycle-bin/{file_id}/delete",
                follow_redirects=True,
            )
            self.assertIn(b"File permanently deleted.", deleted_forever.data)
            self.assertFalse(local_path.exists())

    def test_other_account_cannot_read_or_delete_file(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"owner data"), "owner.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id

        self.client.post("/logout")
        self._register("other@example.com")
        self.assertEqual(self.client.get(f"/files/{file_id}/download").status_code, 404)
        self.assertEqual(
            self.client.post(f"/files/{file_id}/delete").status_code,
            404,
        )
        self.assertEqual(len(self.storage.objects), 1)

    def test_delete_moves_file_to_recycle_bin_and_restore_keeps_encrypted_object(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"delete me"), "delete.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id

        response = self.client.post(f"/files/{file_id}/delete", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"File moved to the recycle bin.", response.data)
        self.assertEqual(len(self.storage.objects), 1)
        self.assertEqual(
            self.client.get(f"/files/{file_id}/download").status_code,
            404,
        )
        recycle = self.client.get("/recycle-bin")
        self.assertIn(b"delete.txt", recycle.data)

        restored = self.client.post(f"/recycle-bin/{file_id}/restore", follow_redirects=True)
        self.assertIn(b"File restored to your vault.", restored.data)
        self.assertEqual(self.client.get(f"/files/{file_id}/download").data, b"delete me")
        self.assertEqual(len(self.storage.objects), 1)

    def test_recycle_bin_expiry_purges_storage_and_metadata(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"expired data"), "expired.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            record = db_session.scalar(select(StoredFile))
            file_id = record.id
            self.storage_path = record.storage_path
        self.client.post(f"/files/{file_id}/delete")
        with self.app.app_context():
            from models import RecycledFile

            item = db_session.get(RecycledFile, file_id)
            item.deleted_at = datetime.now(timezone.utc) - timedelta(days=31)
            db_session.commit()

        response = self.client.get("/recycle-bin")
        self.assertNotIn(b"expired.txt", response.data)
        self.assertNotIn(self.storage_path, self.storage.objects)

    def test_folder_creation_assignment_filter_and_sorting(self):
        self.client.post(
            "/files/upload",
            data={"files": [
                (io.BytesIO(b"large"), "z-report.txt"),
                (io.BytesIO(b"x"), "a-note.txt"),
            ]},
            content_type="multipart/form-data",
        )
        self.client.post("/folders", data={"name": "School"})
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile, VaultFolder

            folder = db_session.scalar(select(VaultFolder).where(VaultFolder.name == "School"))
            report = db_session.scalar(
                select(StoredFile).where(StoredFile.original_name == "z-report.txt")
            )
            report_id = report.id
            folder_id = folder.id

        moved = self.client.post(
            f"/files/{report_id}/folder",
            data={"folder_id": str(folder_id)},
            follow_redirects=True,
        )
        self.assertIn(b"File moved.", moved.data)
        folder_view = self.client.get(f"/vault?folder={folder_id}")
        self.assertIn(b"z-report.txt", folder_view.data)
        self.assertNotIn(b"a-note.txt", folder_view.data)
        unfiled_view = self.client.get("/vault?folder=unfiled")
        self.assertIn(b"a-note.txt", unfiled_view.data)
        self.assertNotIn(b"z-report.txt", unfiled_view.data)
        alpha_view = self.client.get("/vault?sort=name")
        self.assertLess(alpha_view.data.index(b"a-note.txt"), alpha_view.data.index(b"z-report.txt"))
        search_view = self.client.get("/vault?q=report")
        self.assertIn(b"z-report.txt", search_view.data)
        self.assertNotIn(b"a-note.txt", search_view.data)

    def test_folder_deletion_keeps_files_and_moves_them_to_unfiled(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"keep this file"), "keep.txt")},
            content_type="multipart/form-data",
        )
        self.client.post("/folders", data={"name": "To remove"})
        with self.app.app_context():
            from sqlalchemy import select

            from models import FileOrganization, StoredFile, VaultFolder

            file_record = db_session.scalar(select(StoredFile))
            folder = db_session.scalar(
                select(VaultFolder).where(VaultFolder.name == "To remove")
            )
            file_id = file_record.id
            folder_id = folder.id
        self.client.post(
            f"/files/{file_id}/folder",
            data={"folder_id": str(folder_id)},
        )

        deleted = self.client.post(
            f"/folders/{folder_id}/delete",
            follow_redirects=True,
        )

        self.assertEqual(deleted.status_code, 200        )
        self.assertIn(b"Its files are still in your vault as unfiled.", deleted.data)
        unfiled = self.client.get("/vault?folder=unfiled")
        self.assertIn(b"keep.txt", unfiled.data)
        with self.app.app_context():
            from models import StoredFile, VaultFolder

            self.assertIsNone(db_session.get(VaultFolder, folder_id))
            self.assertIsNotNone(db_session.get(StoredFile, file_id))
            placement = db_session.get(FileOrganization, file_id)
            self.assertIsNotNone(placement)
            self.assertIsNone(placement.folder_id)

    def test_user_cannot_delete_another_users_folder(self):
        self.client.post("/folders", data={"name": "Private"})
        with self.app.app_context():
            from sqlalchemy import select

            from models import VaultFolder

            folder_id = db_session.scalar(select(VaultFolder.id))
        self.client.post("/logout")
        self._register("different-user@example.com")

        self.assertEqual(
            self.client.post(f"/folders/{folder_id}/delete").status_code,
            404,
        )
        with self.app.app_context():
            from models import VaultFolder

            self.assertIsNotNone(db_session.get(VaultFolder, folder_id))

    def test_folder_ownership_prevents_cross_account_file_moves(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"private"), "private.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id
        self.client.post("/logout")
        self._register("folder-owner@example.com")
        self.client.post("/folders", data={"name": "Private"})
        with self.app.app_context():
            from sqlalchemy import select

            from models import VaultFolder

            folder_id = db_session.scalar(select(VaultFolder)).id
        self.assertEqual(
            self.client.post(
                f"/files/{file_id}/folder", data={"folder_id": str(folder_id)}
            ).status_code,
            404,
        )

    def test_password_protected_share_downloads_only_after_password_and_can_be_revoked(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"share content"), "shared.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id
        created = self.client.post(
            f"/files/{file_id}/share",
            data={"share_password": "separate-share-pass"},
        )
        self.assertEqual(created.status_code, 200)
        self.assertIn(b"24-hour link", created.data)
        self.assertIn(b"This app is using a local address.", created.data)
        token_url = re.search(rb'value="(http://[^"]+/s/[^"]+)"', created.data)
        self.assertIsNotNone(token_url)
        share_path = urlparse(token_url.group(1).decode()).path
        token = share_path.removeprefix("/s/")

        with self.app.app_context():
            from sqlalchemy import select

            from models import FileShare

            share = db_session.scalar(select(FileShare))
            share_id = share.id
            self.assertNotEqual(share.password_hash, "separate-share-pass")
            self.assertAlmostEqual(
                (share.expires_at - share.created_at).total_seconds(),
                24 * 60 * 60,
                places=1,
            )

        recipient = self.app.test_client()
        self.assertEqual(recipient.get(share_path).status_code, 200)
        self.assertEqual(recipient.get(f"{share_path}/download").status_code, 302)
        wrong_password = recipient.post(share_path, data={"password": "not-the-password"})
        self.assertEqual(wrong_password.status_code, 401)
        unlocked = recipient.post(share_path, data={"password": "separate-share-pass"})
        self.assertEqual(unlocked.status_code, 302)
        download = recipient.get(f"{share_path}/download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.data, b"share content")
        self.assertEqual(download.headers["Cache-Control"], "no-store, private")

        revoked = self.client.post(f"/shares/{share_id}/revoke")
        self.assertEqual(revoked.status_code, 302)
        self.assertEqual(recipient.get(share_path).status_code, 404)

    def test_share_link_uses_configured_public_base_url(self):
        self.app.config["PUBLIC_BASE_URL"] = "https://vault.example.com"
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"public share"), "public.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id

        response = self.client.post(
            f"/files/{file_id}/share",
            data={"share_password": "separate-share-pass"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertRegex(
            response.get_data(as_text=True),
            r'value="https://vault\.example\.com/s/[^"]+"',
        )
        self.assertNotIn(b"This app is using a local address.", response.data)

    def test_share_password_attempts_lock_link_and_expired_links_are_invalid(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"share content"), "shared.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id
        created = self.client.post(
            f"/files/{file_id}/share",
            data={"share_password": "separate-share-pass"},
        )
        token_url = re.search(rb'value="(http://[^"]+/s/[^"]+)"', created.data)
        share_path = urlparse(token_url.group(1).decode()).path
        recipient = self.app.test_client()
        for _ in range(5):
            response = recipient.post(share_path, data={"password": "wrong-password"})
        self.assertEqual(response.status_code, 423)
        self.assertIn(b"This share is temporarily locked.", response.data)

        with self.app.app_context():
            from sqlalchemy import select

            from models import FileShare

            share = db_session.scalar(select(FileShare))
            share.locked_until = None
            share.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            db_session.commit()
        self.assertEqual(recipient.get(share_path).status_code, 404)

    def test_trashed_file_rejects_share_and_revokes_existing_link(self):
        self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(b"shared then trashed"), "shared.txt")},
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            from sqlalchemy import select

            from models import StoredFile

            file_id = db_session.scalar(select(StoredFile)).id
        created = self.client.post(
            f"/files/{file_id}/share",
            data={"share_password": "separate-share-pass"},
        )
        token_url = re.search(rb'value="(http://[^"]+/s/[^"]+)"', created.data)
        share_path = urlparse(token_url.group(1).decode()).path
        self.client.post(f"/files/{file_id}/delete")
        self.assertEqual(self.app.test_client().get(share_path).status_code, 404)

    def test_password_reset_updates_credentials(self):
        with self.app.app_context():
            from sqlalchemy import select

            from extensions import db_session
            from models import User

            user = db_session.scalar(select(User).where(User.email == "owner@example.com"))
            user.reset_nonce = secrets.token_urlsafe(32)
            db_session.commit()
            nonce = user.reset_nonce
        token = URLSafeTimedSerializer(self.app.config["SECRET_KEY"]).dumps(
            {"email": "owner@example.com", "nonce": nonce},
            salt="airspace-password-reset",
        )
        response = self.client.post(
            f"/reset-password/{token}",
            data={
                "password": "a-new-strong-password",
                "confirm_password": "a-new-strong-password",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Your password has been updated.", response.data)

        self.client.post("/logout")
        response = self.client.post(
            "/login",
            data={"email": "owner@example.com", "password": "a-new-strong-password"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn(
            b"This reset link is invalid or expired.",
            self.client.post(
                f"/reset-password/{token}",
                data={
                    "password": "another-new-password",
                    "confirm_password": "another-new-password",
                },
                follow_redirects=True,
            ).data,
        )

    def test_security_headers_are_added(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
