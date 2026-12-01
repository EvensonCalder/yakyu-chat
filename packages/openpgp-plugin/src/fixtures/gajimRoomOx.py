import json
import sys
from base64 import b64decode

import pysequoia as pgp
from nbxmpp.modules.openpgp import create_message_stanza
from nbxmpp.modules.openpgp import create_signcrypt_node
from nbxmpp.modules.openpgp import parse_signcrypt
from nbxmpp.protocol import JID
from nbxmpp.protocol import Message
from nbxmpp.simplexml import Node


parameters = json.load(sys.stdin)
account_key = pgp.decrypt(
    bytes=parameters["secret"].encode(), passwords=[parameters["password"]]
)
secret = pgp.Cert.from_bytes(account_key.bytes)
peer = pgp.Cert.from_bytes(parameters["peer"].encode())
room = JID.from_string(parameters["room"])

if parameters["mode"] == "decrypt":
    stanza = Node(node=parameters["stanza"])
    ciphertext = b64decode(stanza.getTag("openpgp").getData())
    result = pgp.decrypt(
        bytes=ciphertext,
        decryptor=secret.secrets.decryptor(),
        store=lambda _: [peer],
    )
    assert any(signature.certificate.upper() == peer.fingerprint.upper() for signature in result.valid_sigs)
    payload, recipients, _ = parse_signcrypt(Node(node=result.bytes.decode()))
    assert recipients == [room]
    assert any(isinstance(child, Node) and child.getData().startswith(parameters["body"]) for child in payload)
else:
    message = Message(to=room, typ="groupchat", body=parameters["body"])
    envelope = create_signcrypt_node(message, [room], [])
    ciphertext = pgp.encrypt(
        bytes=str(envelope).encode(),
        recipients=[peer, secret],
        signer=secret.secrets.signer(),
        armor=False,
    )
    create_message_stanza(message, ciphertext, True)
    print(message.getTag("openpgp").getData())
