"""The Cartio lab's saved configs must not carry the collector accounts.

``labs/cartio/README.md`` adds ``cartio-ro``, ``cartio`` and ``cartio-snmp`` after
first boot with values from the password manager. Saving configs from the running
lab in EVE captures them, so this fails when such a save is committed. Failures
name the node and account only, never the line, which holds the credential.
"""

from __future__ import annotations

import re
import unittest

from evelab.common.codec import decode_blob
from evelab.common.paths import REPO_ROOT
from evelab.common.unl import RawLab

LAB = REPO_ROOT / "labs" / "cartio" / "cartio_test_lab.unl"
ACCOUNT = re.compile(
    r"^\s*(?:username|createUser|usmUser|snmp-server\s+user)\s+[\"']?(cartio[\w-]*)",
    re.IGNORECASE | re.MULTILINE,
)
# The user is the last argument. Match only there, so a passphrase that starts with
# "cartio" is never taken for the account and printed.
NET_SNMP_USER = re.compile(
    r"\bnet-snmp-create-v3-user[ \t].*[ \t][\"']?(cartio[\w-]*)[\"']?[ \t]*(?:$|[;&|>])",
    re.MULTILINE,
)


def accounts(text: str) -> list[str]:
    return ACCOUNT.findall(text) + NET_SNMP_USER.findall(text)


class CartioCredentialsTest(unittest.TestCase):
    def test_pattern_finds_each_account_form(self) -> None:
        text = (
            "username cartio-ro privilege 15 secret 9 x\n"
            "username cartio privilege 15 secret 9 x\n"
            'createUser cartio-snmp SHA "x" AES "x"\n'
            "snmp-server user cartio-snmp CARTIO-RO v3 auth sha x priv aes x\n"
            "net-snmp-create-v3-user -ro -a SHA -A 'x' -x AES -X 'x' cartio-snmp\n"
            "username admin privilege 15 secret 9 x\n"
            "snmp-server group CARTIO-RO v3 priv read CARTIO-RO\n"
        )
        self.assertEqual(accounts(text), ["cartio-ro", "cartio"] + ["cartio-snmp"] * 3)

    def test_passphrase_is_not_reported_as_an_account(self) -> None:
        text = "net-snmp-create-v3-user -ro -a SHA -A cartio-pass -x AES -X x admin\n"
        self.assertEqual(accounts(text), [])

    def test_saved_configs_have_no_collector_accounts(self) -> None:
        lab = RawLab.from_bytes(LAB.read_bytes(), LAB)
        names = {n.id: n.name for n in lab.nodes()}
        found = []
        blobs = lab.config_blobs()
        self.assertTrue(blobs)
        for blob in blobs:
            decoded = decode_blob(blob.b64)
            if decoded is None:
                self.fail(f"config {blob.id} is not readable text")
            found += [f"{names.get(blob.id)}: {a}" for a in accounts(decoded.text)]
        self.assertEqual(found, [], "remove these accounts from the saved configs")


if __name__ == "__main__":
    unittest.main()
