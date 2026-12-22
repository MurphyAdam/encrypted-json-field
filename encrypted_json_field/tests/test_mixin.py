import json
from types import SimpleNamespace
from unittest import TestCase

from django.conf import settings
from django.core.exceptions import ValidationError

if not settings.configured:
    settings.configure(SECRET_KEY="test-only-secret-key")

from encrypted_json_field import EncryptedJSONField
from encrypted_json_field.fields.char_field import EncryptedCharField
from encrypted_json_field.mixins import _get_encryption_key


class EncryptedJSONFieldTestCase(TestCase):
    def setUp(self):
        self.field = EncryptedJSONField()
        self.data = {"id": 1, "name": "Bob", "others": ["A", "B"]}

    def test_encrypt(self):
        raw_value = json.dumps(self.data)
        encrypted_value = self.field.encrypt(raw_value)
        self.assertEqual(json.loads(self.field.decrypt(encrypted_value)), self.data)

    def test_get_prep_value_round_trip(self):
        encrypted_value = self.field.get_prep_value(self.data)
        self.assertEqual(set(encrypted_value), {"_data"})
        self.assertIsInstance(encrypted_value["_data"], str)
        self.assertEqual(self.field.to_python(encrypted_value), self.data)

    def test_from_db_value_round_trip(self):
        encrypted_value = self.field.get_prep_value(self.data)
        self.assertEqual(
            self.field.from_db_value(json.dumps(encrypted_value)),
            self.data,
        )

    def test_to_python_invalid_json(self):
        with self.assertRaises(ValidationError):
            self.field.to_python("invalid_json")

    def test_to_python_unencrypted_values(self):
        self.assertEqual(self.field.to_python(json.dumps(self.data)), self.data)
        self.assertEqual(self.field.to_python(self.data), self.data)

    def test_to_python_invalid_encrypted_value(self):
        with self.assertRaises(ValidationError) as context:
            self.field.to_python({"_data": "invalid"})
        self.assertEqual(context.exception.code, "decryption_failure")

    def test_encrypted_char_field_round_trip(self):
        field = EncryptedCharField(max_length=64)
        raw_value = "plain text"
        encrypted_value = field.get_prep_value(raw_value)

        self.assertEqual(set(encrypted_value), {"_data"})
        self.assertIsInstance(encrypted_value["_data"], str)
        self.assertEqual(field.from_db_value(json.dumps(encrypted_value)), raw_value)

    def test_encryption_key_resolution_preserves_legacy_precedence(self):
        settings_with_both_keys = SimpleNamespace(
            SECRET_KEY="default-key",
            ENCRYPTED_JSON_FIELD_SECRET="documented-key",
            ENCRYPTED_JSON_SECRET_KEY="legacy-key",
        )
        settings_with_documented_key = SimpleNamespace(
            SECRET_KEY="default-key",
            ENCRYPTED_JSON_FIELD_SECRET="documented-key",
        )
        settings_with_default_key = SimpleNamespace(SECRET_KEY="default-key")

        self.assertEqual(_get_encryption_key(settings_with_both_keys), "legacy-key")
        self.assertEqual(_get_encryption_key(settings_with_documented_key), "documented-key")
        self.assertEqual(_get_encryption_key(settings_with_default_key), "default-key")
