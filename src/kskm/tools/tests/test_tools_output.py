from unittest import TestCase

from kskm.common.data import AlgorithmDNSSEC, Key
from kskm.keymaster.inventory import DNSRecords


class Test_DNSRecords(TestCase):
    def test_dns_rrset_formatting(self) -> None:
        """Test formatting of DNS records for a key"""
        public_key = "a6pjI4avSn+4pebQyY/gK6KaX9rwUI9EMt6tXIFLiMeYmUpMmZiT+cJs6n3foNKHlIy7r7ZZglQjorkBh9dtMQ=="
        key = Key(
            key_identifier="EC1",
            key_tag=12345,
            ttl=1978,
            flags=256,
            protocol=3,
            algorithm=AlgorithmDNSSEC.ECDSAP256SHA256,
            public_key=public_key.encode(),
        )

        dns = DNSRecords.from_key(key)
        formatted = "\n".join(dns.format(indent=0, max_length=100))

        expected = "\n".join(
            [
                ". IN DS 12345 13 2 149390324AC5B98E375B92CBE5A9F75A44A6A92E26BC7FF9078B8051BCC8214B",
                ". IN DNSKEY 256 3 13 (",
                "    a6pjI4avSn+4pebQyY/gK6KaX9rwUI9EMt6tXIFLiMeYmUpMmZiT+cJs6n3foNKHlIy7r7ZZglQjorkBh9dtMQ==",
                ")",
            ]
        )
        assert formatted == expected
