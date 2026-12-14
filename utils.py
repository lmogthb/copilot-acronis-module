import urllib3
from elasticsearch7 import Elasticsearch
from loguru import logger


def warn_once_about_insecure_tls() -> None:
    """State once, at startup, that the Wazuh Indexer's certificate isn't verified.

    Wazuh ships a self-signed certificate, so CoPilot's modules connect with `verify_certs=False`;
    the per-request warnings would bury real errors in the logs.
    """
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    logger.warning(
        "TLS certificate verification is disabled for the Wazuh Indexer connection (verify_certs=False), "
        "as Wazuh ships a self-signed certificate. Traffic is encrypted, the server identity is not validated.",
    )


def create_wazuh_indexer_client(host: str, username: str, password: str) -> Elasticsearch:
    return Elasticsearch(
        [host],
        http_auth=(username, password),
        verify_certs=False,
        ssl_show_warn=False,
        timeout=15,
        max_retries=3,
        retry_on_timeout=False,
    )
