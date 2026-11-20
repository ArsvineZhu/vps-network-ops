import pytest
from pydantic import ValidationError

from vps_ops.models import CommercialEgress
from vps_ops.output import public_data


def test_secret_models_cannot_be_publicly_dumped(snapshot):
    device = next(iter(snapshot.secrets.devices.values()))
    with pytest.raises(TypeError):
        public_data(device)
    with pytest.raises(ValidationError):
        device.model_validate({**device.model_dump(), "operating_system": "Windows"})


def test_socks_rejects_tls_and_http_udp():
    from vps_ops.models import Endpoint, ExitIdentity, ProxyAuthentication

    base = dict(
        endpoint=Endpoint(host="192.0.2.1", port=1080),
        authentication=ProxyAuthentication(kind="source-ip"),
        identity=ExitIdentity(mode="fixed", expected_ipv4="192.0.2.2"),
    )
    with pytest.raises(ValidationError):
        CommercialEgress.model_validate(
            base | {"protocol": "socks5", "tls_server_name": "proxy.example.net"}
        )
    with pytest.raises(ValidationError):
        CommercialEgress.model_validate(base | {"protocol": "http-connect", "udp": True})
