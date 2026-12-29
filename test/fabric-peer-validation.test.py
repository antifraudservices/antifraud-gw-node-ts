# Flow contract: read the exact committed peer block and accept only matching
# endorser transactions whose peer validation codes are valid.
import base64
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

source = Path(__file__).resolve().parents[1] / 'scripts' / 'prove-isolated-fabric.py'
spec = spec_from_file_location('prove_isolated_fabric', source)
proof = module_from_spec(spec)
spec.loader.exec_module(proof)

CHANNEL = 'identity-global'
TRANSACTION = 'a' * 64


def block(*, channel=CHANNEL, number='8', codes=b'\x00', kind=3):
    return {
        'header': {'number': number},
        'data': {'data': [{'payload': {'header': {'channel_header': {
            'channel_id': channel, 'tx_id': TRANSACTION, 'type': kind,
        }}}}]},
        'metadata': {'metadata': ['', '', base64.b64encode(codes).decode('ascii')]},
    }


class PeerValidationTest(unittest.TestCase):
    def test_accepts_exact_transaction_marked_valid_by_peer(self):
        self.assertEqual(proof.validated_peer_transactions(block(), CHANNEL, 8), [
            {'block': 8, 'transactionId': TRANSACTION, 'validationCode': 0},
        ])

    def test_refuses_wrong_channel_block_kind_validation_code_and_length(self):
        for row in (
            block(channel='identity-na'), block(number='9'), block(kind=1),
            block(codes=b'\x0b'), block(codes=b''), block(codes=b'\x00\x00'),
        ):
            with self.subTest(row=row), self.assertRaises(RuntimeError):
                proof.validated_peer_transactions(row, CHANNEL, 8)


if __name__ == '__main__':
    unittest.main()
