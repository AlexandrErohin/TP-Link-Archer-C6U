from unittest import main, TestCase
from unittest.mock import patch, MagicMock
from requests import Session
from tplinkrouterc6u import TPLinkVR400v2Client, ClientException


class TestTPLinkVR400v2Client(TestCase):
    def setUp(self):
        self.obj = TPLinkVR400v2Client('', '')

    def test_supports_false(self):
        responses = [
            'var param1="0x1A"\nvar param2="0x2B"\nignored line\n',
            '404',
            'var nn="dfgdfg"\nvar ee="0x2B"\n'
        ]

        fake_responses = []
        for text in responses:
            r = MagicMock()
            r.text = text
            fake_responses.append(r)

        with patch.object(Session, "get", side_effect=fake_responses):
            for _ in range(len(fake_responses)):
                result = self.obj.supports()
                self.assertFalse(result)

    def test_supports_false_standard_mr200(self):
        # Without userSetting this client must decline so MR200 can claim the device.
        fake_response = MagicMock()
        fake_response.text = (
            'var nn="0x1A"\n'
            'var ee="0x2B"\n'
        )

        with patch.object(Session, "get", return_value=fake_response):
            result = self.obj.supports()

        self.assertEqual(result, False)

    def test_supports_true_vr400v2_style(self):
        fake_response = MagicMock()
        fake_response.text = (
            'var userSetting=1;\n'
            'var ee="010001";\n'
            'var nn="0x123456";\n'
            '$.ret=0;\n'
        )

        with patch.object(Session, "get", return_value=fake_response):
            result = self.obj.supports()

        self.assertEqual(result, True)

    def test_logout_negative_ret_keeps_the_token(self):
        class FakeResp:
            def __init__(self, text):
                self.text = text

        self.obj.req.headers['TokenID'] = 'token'
        self.obj.req_act = lambda acts: (FakeResp('$.ret=-1;'), None)
        with self.assertRaises(ClientException) as error:
            self.obj.logout()
        self.assertIn('Logout failed. Error code: -1', str(error.exception))
        self.assertEqual(self.obj.req.headers['TokenID'], 'token')

        self.obj.req_act = lambda acts: (FakeResp('$.ret=0;'), None)
        self.obj.logout()
        self.assertNotIn('TokenID', self.obj.req.headers)


if __name__ == '__main__':
    main()
