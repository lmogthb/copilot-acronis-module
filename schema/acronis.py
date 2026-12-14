"""What CoPilot sends to `POST /collect`, and what it gets back.

The credentials are `SecretStr`, so a request that is logged or shown never carries them in clear;
read them with `.get_secret_value()` where they are used.
"""

import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel
from pydantic import Field
from pydantic import SecretStr
from pydantic import field_validator

MAX_WINDOW_SECONDS = 24 * 3600
_TIME_RANGE = re.compile(r"^-(\d{1,4})([mh])$")


class Request(BaseModel):
    integration: Literal["acronis"]
    # Becomes part of an index pattern (`acronis-<code>_*`): never a wildcard or a comma.
    customer_code: str = Field(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9_+-]{0,49}$")
    graylog_host: str = Field(..., min_length=1, max_length=255)
    graylog_port: str = Field(..., pattern=r"^[0-9]{1,5}$")
    wazuh_indexer_host: str = Field(..., min_length=1, max_length=2048)
    wazuh_indexer_username: str = Field(..., min_length=1)
    wazuh_indexer_password: SecretStr
    base_url: str = Field(..., description="The customer's Acronis data center, e.g. https://us5-cloud.acronis.com")
    client_id: str = Field(..., min_length=1, max_length=255)
    client_secret: SecretStr
    time_range: str = Field("-24h", description="How far back to read: -<n>m or -<n>h, at most 24 hours.")

    @field_validator("base_url")
    @classmethod
    def https_host_only(cls, value: str) -> str:
        # The client secret is sent there: only an https host, nothing that could redirect it.
        parts = urlsplit(value.strip())
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.port is not None
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
        ):
            raise ValueError("must be https://<host>")
        return f"https://{parts.hostname}"

    @field_validator("time_range")
    @classmethod
    def bounded_window(cls, value: str) -> str:
        match = _TIME_RANGE.match(value)
        if not match:
            raise ValueError("must be -<n>m or -<n>h")
        seconds = int(match.group(1)) * (60 if match.group(2) == "m" else 3600)
        if not 0 < seconds <= MAX_WINDOW_SECONDS:
            raise ValueError("must be more than nothing and at most 24 hours")
        return value

    @property
    def window_ns(self) -> int:
        match = _TIME_RANGE.match(self.time_range)
        return int(match.group(1)) * (60 if match.group(2) == "m" else 3600) * 1_000_000_000


class Response(BaseModel):
    success: bool
    message: str
    incidents: int = 0
    detections: int = 0
    alerts: int = 0
