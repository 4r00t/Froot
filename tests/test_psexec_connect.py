"""PsexecClient.connect() — regression for the 'int' object has no attribute
'setTimeout' bug: calling dce.disconnect() right after the reachability
probe zeroed out DCERPCTransportFactory's own SMB connection (Impacket's
SMBTransport.disconnect() sets self.__smb_connection = 0 when it owns it),
so the later get_smb_connection() call returned 0 instead of a real
connection object. connect() must leave the dce connected."""
from unittest.mock import MagicMock, patch

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.psexec_client import PsexecClient


def test_connect_does_not_disconnect_the_dce_before_fetching_smb_connection():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)

    mock_smb = MagicMock()
    mock_dce = MagicMock()
    mock_transport = MagicMock()
    mock_transport.get_dce_rpc.return_value = mock_dce
    mock_transport.get_smb_connection.return_value = mock_smb

    with patch("froot.domains.ad.proto.psexec_client.transport.DCERPCTransportFactory", return_value=mock_transport):
        client.connect()

    mock_dce.connect.assert_called_once()
    mock_dce.disconnect.assert_not_called()
    mock_smb.setTimeout.assert_called_once_with(100000)
