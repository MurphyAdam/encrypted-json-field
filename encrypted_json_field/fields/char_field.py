import json
from typing import Dict, Optional

from encrypted_json_field.mixins import EncryptionMixin

from django.core.exceptions import ValidationError
from django.db.models import JSONField


class EncryptedCharField(EncryptionMixin, JSONField):
    """Encrypted character values stored in the existing JSON wrapper format."""

    description = "Encrypted Char field"

    def to_python(self, value):
        if value is None:
            return value

        if isinstance(value, (bytes, str)):
            try:
                value = json.loads(value, cls=self.decoder)
                if isinstance(value, str):
                    return self.to_python(value)
                if _data := value.get("_data"):
                    value = _data
                else:
                    return value
            except json.JSONDecodeError as exc:
                raise ValidationError(
                    "Failed to decode JSON value.",
                    code="invalid_json",
                    params={"value": value},
                ) from exc
        elif _data := value.get("_data"):
            value = _data
        else:
            return value

        try:
            if isinstance(value, dict):
                value = json.dumps(value, cls=self.encoder)
            return json.loads(self.decrypt(value))
        except Exception as exc:
            raise ValidationError(
                f"Failed to decrypt. {exc}",
                code="decryption_failure",
                params={"value": value},
            ) from exc

    def from_db_value(self, value, *args, **kwargs):
        return self.to_python(value)

    def get_prep_value(self, value) -> Optional[Dict[str, str]]:
        if value is None:
            return None

        encrypted_value = self.encrypt(json.dumps(value, cls=self.encoder)).decode("utf-8")
        return {"_data": encrypted_value}
