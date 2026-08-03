import sys
import os
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock dependencies that are not available in the environment to allow importing main
mock_modules = [
    'mysql', 'mysql.connector', 'fpdf', 'passlib', 'passlib.context',
    'requests', 'scapy', 'scapy.all', 'packaging'
]

for module in mock_modules:
    m = MagicMock()
    sys.modules[module] = m
    if module in ['mysql', 'passlib', 'scapy']:
        m.__path__ = []

from main import authenticate_ldap

class MockEntry:
    def __init__(self, entry_dn, attributes):
        self.entry_dn = entry_dn
        # Provide attribute values as properties based on keys in dict
        for k, v in attributes.items():
            setattr(self, k, v)

    def __contains__(self, item):
        return hasattr(self, item)


class TestAuthenticateLdap(unittest.TestCase):

    def setUp(self):
        # We need to override the global variables in main module since they are evaluated on import
        patch_server = patch('main.LDAP_SERVER', 'test.ldap.server:389')
        patch_base = patch('main.LDAP_BASE_DN', 'dc=test,dc=com')
        patch_bind = patch('main.LDAP_BIND_DN', 'cn=binduser')
        patch_pass = patch('main.LDAP_BIND_PASSWORD', 'bindpass')

        self.addCleanup(patch_server.stop)
        self.addCleanup(patch_base.stop)
        self.addCleanup(patch_bind.stop)
        self.addCleanup(patch_pass.stop)

        patch_server.start()
        patch_base.start()
        patch_bind.start()
        patch_pass.start()

    @patch('main.LDAP_SERVER', None)
    def test_missing_environment_variables(self):
        success, message = authenticate_ldap('testuser', 'testpass')
        self.assertFalse(success)
        self.assertEqual(message, "LDAP configuration incomplete")

    @patch('main.Server')
    @patch('main.Connection')
    def test_user_not_found(self, mock_connection, mock_server):
        # Setup mock connection to return no entries for search
        mock_conn_instance = mock_connection.return_value
        mock_conn_instance.entries = []

        success, message = authenticate_ldap('nonexistentuser', 'testpass')

        self.assertFalse(success)
        self.assertEqual(message, "User not found in Directory")
        # Ensure search was called
        mock_conn_instance.search.assert_called()

    @patch('main.Server')
    @patch('main.Connection')
    def test_invalid_credentials(self, mock_connection_class, mock_server):
        # First connection (service account)
        service_conn = MagicMock()
        user_conn = MagicMock()

        # We return different connections based on the number of times it's called
        mock_connection_class.side_effect = [service_conn, user_conn]

        # User is found
        mock_entry = MockEntry('uid=testuser,dc=test,dc=com', {'cn': 'Test User'})
        service_conn.entries = [mock_entry]

        # But second connection (user bind) fails
        user_conn.bind.return_value = False

        success, message = authenticate_ldap('testuser', 'wrongpass')

        self.assertFalse(success)
        self.assertEqual(message, "Invalid Credentials")
        user_conn.bind.assert_called_once()

    @patch('main.Server')
    @patch('main.Connection')
    def test_successful_authentication_standard_user(self, mock_connection_class, mock_server):
        service_conn = MagicMock()
        user_conn = MagicMock()
        mock_connection_class.side_effect = [service_conn, user_conn]

        mock_entry = MockEntry('uid=testuser,dc=test,dc=com', {
            'cn': 'Test User',
            'mail': 'testuser@example.com',
            'departmentNumber': 'CS',
            'title': 'Engineer',
            'employeeNumber': '12345',
            'telephoneNumber': '555-1234',
            'description': 'Dev'
        })
        service_conn.entries = [mock_entry]
        user_conn.bind.return_value = True

        success, user_info = authenticate_ldap('testuser', 'correctpass')

        self.assertTrue(success)
        self.assertIsInstance(user_info, dict)
        self.assertEqual(user_info['username'], 'testuser')
        self.assertEqual(user_info['name'], 'Test User')
        self.assertEqual(user_info['email'], 'testuser@example.com')
        self.assertEqual(user_info['role'], 'user')

    @patch('main.Server')
    @patch('main.Connection')
    def test_successful_authentication_admin_user(self, mock_connection_class, mock_server):
        service_conn = MagicMock()
        user_conn = MagicMock()
        mock_connection_class.side_effect = [service_conn, user_conn]

        mock_entry = MockEntry('uid=adminuser,dc=test,dc=com', {
            'cn': 'Admin User',
            'mail': 'adminuser@iitm.ac.in',
        })
        service_conn.entries = [mock_entry]
        user_conn.bind.return_value = True

        # Use patch.dict to set the ADMIN_USERS environment variable
        with patch.dict(os.environ, {'ADMIN_USERS': 'adminuser@iitm.ac.in'}):
            success, user_info = authenticate_ldap('adminuser', 'correctpass')

        self.assertTrue(success)
        self.assertEqual(user_info['role'], 'admin')

    @patch('main.Server')
    @patch('main.Connection')
    def test_successful_authentication_hardcoded_admin(self, mock_connection_class, mock_server):
        service_conn = MagicMock()
        user_conn = MagicMock()
        mock_connection_class.side_effect = [service_conn, user_conn]

        mock_entry = MockEntry('uid=irudayaraj,dc=test,dc=com', {
            'cn': 'Hardcoded Admin',
        })
        service_conn.entries = [mock_entry]
        user_conn.bind.return_value = True

        success, user_info = authenticate_ldap('irudayaraj', 'correctpass')

        self.assertTrue(success)
        self.assertEqual(user_info['role'], 'admin')

    @patch('main.Server')
    def test_exception_handling(self, mock_server):
        mock_server.side_effect = Exception("Connection Failed")

        success, message = authenticate_ldap('testuser', 'testpass')

        self.assertFalse(success)
        self.assertEqual(message, "Authentication Service Unavailable")

if __name__ == '__main__':
    unittest.main()
