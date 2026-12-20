// @scope.file yakyu_xmpp.ns
// @hash sha256:4de8c8309a9419ae
// Centralize canonical XMPP, XEP, and Fluux/Yakyu XML namespace URI constants shared across framing, SASL, Stream Management, and stanza codecs.

// RFC 6120 / RFC 6121 Core XMPP
pub const JABBER_CLIENT: &str = "jabber:client";
pub const STREAM: &str = "http://etherx.jabber.org/streams";
pub const XMPP_STREAMS: &str = "urn:ietf:params:xml:ns:xmpp-streams";
pub const XMPP_STANZAS: &str = "urn:ietf:params:xml:ns:xmpp-stanzas";
pub const SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
pub const BIND: &str = "urn:ietf:params:xml:ns:xmpp-bind";
pub const TLS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
pub const SESSION: &str = "urn:ietf:params:xml:ns:xmpp-session";
pub const ROSTER: &str = "jabber:iq:roster";

// RFC 7395 XMPP over WebSocket
pub const FRAMING: &str = "urn:ietf:params:xml:ns:xmpp-framing";

// XEP-0388 / XEP-0386 / XEP-0484 Modern Auth & Binding
pub const SASL2: &str = "urn:xmpp:sasl:2";
pub const BIND2: &str = "urn:xmpp:bind:0";
pub const FAST: &str = "urn:xmpp:fast:0";

// XEP-0198 / XEP-0199 / XEP-0352 Session & Stream Control
pub const SM: &str = "urn:xmpp:sm:3";
pub const PING: &str = "urn:xmpp:ping";
pub const CSI: &str = "urn:xmpp:csi:0";

// XEP-0313 / XEP-0059 / XEP-0431 Archive Management & RSM
pub const MAM: &str = "urn:xmpp:mam:2";
pub const RSM: &str = "http://jabber.org/protocol/rsm";
pub const FULLTEXT: &str = "urn:xmpp:fulltext:0";
pub const MAM_FULLTEXT_FIELD: &str = "{urn:xmpp:fulltext:0}fulltext";

// XEP-0045 / XEP-0402 / XEP-0421 / XEP-0425 / XEP-0317 MUC
pub const MUC: &str = "http://jabber.org/protocol/muc";
pub const MUC_USER: &str = "http://jabber.org/protocol/muc#user";
pub const MUC_OWNER: &str = "http://jabber.org/protocol/muc#owner";
pub const MUC_ADMIN: &str = "http://jabber.org/protocol/muc#admin";
pub const MUC_ROOMCONFIG: &str = "http://jabber.org/protocol/muc#roomconfig";
pub const CONFERENCE: &str = "jabber:x:conference";
pub const BOOKMARKS: &str = "urn:xmpp:bookmarks:1";
pub const BOOKMARKS_NOTIFY: &str = "urn:xmpp:bookmarks:1+notify";
pub const OCCUPANT_ID: &str = "urn:xmpp:occupant-id:0";
pub const MESSAGE_MODERATE: &str = "urn:xmpp:message-moderate:1";
pub const MESSAGE_MODERATE_V0: &str = "urn:xmpp:message-moderate:0";
pub const HATS: &str = "urn:xmpp:hats:0";

// Messaging XEPs
pub const CARBONS: &str = "urn:xmpp:carbons:2";
pub const RECEIPTS: &str = "urn:xmpp:receipts";
pub const CHATSTATES: &str = "http://jabber.org/protocol/chatstates";
pub const MESSAGE_CORRECT: &str = "urn:xmpp:message-correct:0";
pub const MESSAGE_RETRACT: &str = "urn:xmpp:message-retract:1";
pub const MESSAGE_RETRACT_V0: &str = "urn:xmpp:message-retract:0";
pub const REACTIONS: &str = "urn:xmpp:reactions:0";
pub const REPLY: &str = "urn:xmpp:reply:0";
pub const FALLBACK: &str = "urn:xmpp:fallback:0";
pub const FALLBACK_LEGACY: &str = "urn:xmpp:feature-fallback:0";
pub const SID: &str = "urn:xmpp:sid:0";
pub const CHAT_MARKERS: &str = "urn:xmpp:chat-markers:0";
pub const MDS_DISPLAYED: &str = "urn:xmpp:mds:displayed:0";
pub const MDS_DISPLAYED_NOTIFY: &str = "urn:xmpp:mds:displayed:0+notify";
pub const HINTS: &str = "urn:xmpp:hints";
pub const EME: &str = "urn:xmpp:eme:0";
pub const FASTEN: &str = "urn:xmpp:fasten:0";
pub const STYLING: &str = "urn:xmpp:styling:0";
pub const REFERENCE: &str = "urn:xmpp:reference:0";

// Discovery & Capabilities
pub const DISCO_INFO: &str = "http://jabber.org/protocol/disco#info";
pub const DISCO_ITEMS: &str = "http://jabber.org/protocol/disco#items";
pub const CAPS: &str = "http://jabber.org/protocol/caps";
pub const DATA_FORMS: &str = "jabber:x:data";

// PubSub & PEP
pub const PUBSUB: &str = "http://jabber.org/protocol/pubsub";
pub const PUBSUB_EVENT: &str = "http://jabber.org/protocol/pubsub#event";
pub const PUBSUB_OWNER: &str = "http://jabber.org/protocol/pubsub#owner";
pub const PUBSUB_PUBLISH_OPTIONS: &str = "http://jabber.org/protocol/pubsub#publish-options";
pub const PUBSUB_NODE_CONFIG: &str = "http://jabber.org/protocol/pubsub#node_config";

// XEP-0373 / XEP-0374 OpenPGP for XMPP (OX)
pub const OPENPGP: &str = "urn:xmpp:openpgp:0";
pub const OPENPGP_PUBLIC_KEYS: &str = "urn:xmpp:openpgp:0:public-keys";
pub const OPENPGP_PUBLIC_KEYS_NOTIFY: &str = "urn:xmpp:openpgp:0:public-keys+notify";
pub const OPENPGP_SECRET_KEY: &str = "urn:xmpp:openpgp:0:secret-key";
pub const OPENPGP_IM: &str = "urn:xmpp:openpgp:im:0";

// Files & Media
pub const HTTP_UPLOAD: &str = "urn:xmpp:http:upload:0";
pub const HTTP_UPLOAD_RETENTION: &str = "urn:processone:http-upload:retention:0";
pub const SFS: &str = "urn:xmpp:sfs:0";
pub const ESFS: &str = "urn:xmpp:esfs:0";
pub const ESFS_CIPHER_AES_256_GCM: &str = "urn:xmpp:ciphers:aes-256-gcm-nopadding:0";
pub const URL_DATA: &str = "http://jabber.org/protocol/url-data";
pub const FILE_METADATA: &str = "urn:xmpp:file:metadata:0";
pub const FILE_METADATA_ALT: &str = "urn:xmpp:file-metadata:0";
pub const OOB: &str = "jabber:x:oob";
pub const THUMBS: &str = "urn:xmpp:thumbs:1";

// Profile, Avatar, Blocking & Utility
pub const AVATAR_METADATA: &str = "urn:xmpp:avatar:metadata";
pub const AVATAR_METADATA_NOTIFY: &str = "urn:xmpp:avatar:metadata+notify";
pub const AVATAR_DATA: &str = "urn:xmpp:avatar:data";
pub const VCARD4: &str = "urn:ietf:params:xml:ns:vcard-4.0";
pub const VCARD_TEMP: &str = "vcard-temp";
pub const VCARD_UPDATE: &str = "vcard-temp:x:update";
pub const NICK: &str = "http://jabber.org/protocol/nick";
pub const BLOCKING: &str = "urn:xmpp:blocking";
pub const LAST: &str = "jabber:iq:last";
pub const TIME: &str = "urn:xmpp:time";
pub const IDLE: &str = "urn:xmpp:idle:1";
pub const DELAY: &str = "urn:xmpp:delay";
pub const DELAY_LEGACY: &str = "jabber:x:delay";
pub const FORWARD: &str = "urn:xmpp:forward:0";
pub const REGISTER: &str = "jabber:iq:register";
pub const XHTML: &str = "http://www.w3.org/1999/xhtml";

// Fluux / Yakyu Extensions
pub const FLUUX: &str = "urn:xmpp:fluux:0";
pub const FLUUX_VERIFICATIONS_V0: &str = "urn:xmpp:fluux:verifications:0";
pub const FLUUX_VERIFICATIONS: &str = "urn:xmpp:fluux:verifications:1";
pub const FLUUX_VERIFICATIONS_NOTIFY: &str = "urn:xmpp:fluux:verifications:1+notify";
pub const FLUUX_SAVED_MESSAGES: &str = "urn:xmpp:fluux:saved-messages:0";
pub const FLUUX_SAVED_MESSAGES_NOTIFY: &str = "urn:xmpp:fluux:saved-messages:0+notify";
pub const FLUUX_CONVERSATIONS: &str = "urn:xmpp:fluux:conversations:0";
pub const FLUUX_CONVERSATIONS_NOTIFY: &str = "urn:xmpp:fluux:conversations:0+notify";
pub const FLUUX_PINNED_CONVERSATIONS: &str = "urn:xmpp:fluux:pinned-conversations:0";
pub const FLUUX_PINNED_CONVERSATIONS_NOTIFY: &str = "urn:xmpp:fluux:pinned-conversations:0+notify";
pub const FLUUX_IGNORED: &str = "urn:xmpp:fluux:ignored:0";
pub const FLUUX_IGNORED_NOTIFY: &str = "urn:xmpp:fluux:ignored:0+notify";
pub const FLUUX_POLL: &str = "urn:fluux:poll:0";
pub const FLUUX_FORWARD_QUOTE: &str = "urn:fluux:forward-quote:0";
pub const FLUUX_MENTION_ALL: &str = "urn:fluux:mentions:0";
pub const MENTION_ALL: &str = "urn:xmpp:mention-all:0";
