//! RDP client model: TPKT/X.224 connection sequence, MCS
//! Connect-Initial with GCC conference-create (channel
//! definitions, client core data), user-channel join, security
//! negotiation (NLA/SSL/HYBRID), and virtual-channel registry —
//! the client-side state machine of an RDP session setup.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

// ---------- TPKT ----------

/// TPKT header (RFC 1006): version, reserved, length.
pub const TPKT_VERSION: u8 = 3;

/// Build a TPKT-framed packet.
pub fn tpkt_wrap(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(TPKT_VERSION);
    out.push(0);
    let len = (4 + payload.len()) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Unwrap TPKT: returns (payload, consumed). Errors on bad version.
pub fn tpkt_unwrap(buf: &[u8]) -> Result<(&[u8], usize), RdpError> {
    if buf.len() < 4 {
        return Err(RdpError::Truncated("tpkt"));
    }
    if buf[0] != TPKT_VERSION {
        return Err(RdpError::BadVersion(buf[0]));
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len < 4 || buf.len() < len {
        return Err(RdpError::Truncated("tpkt-body"));
    }
    Ok((&buf[4..len], len))
}

// ---------- X.224 ----------

/// X.224 connection request (CR) TPDU.
#[derive(Debug, Clone, Default)]
pub struct X224Cr {
    /// Calling/called TSAPs (usually 0).
    pub calling_tsap: u16,
    pub called_tsap: u16,
    /// High-layer protocol: RDP_NEG_REQ = 1.
    pub hl_proto: Option<NegReq>,
}

/// RDP Negotiation Request (RDP_NEG_REQ) embedded in CR.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NegReq {
    /// flags: RESTRICTED_ADMIN_MODE etc.
    pub flags: u8,
    /// Requested protocols bitmask.
    pub protocols: u32,
}

/// RDP Negotiation Response.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NegRsp {
    /// Selected protocol (0=none, 1=SSL, 2=Hybrid/ CredSSP, 8+ext).
    pub selected: u32,
    /// Failure code if selected==0.
    pub failure: u32,
}

/// Serialize X.224 CR into bytes (TPKT payload).
pub fn x224_cr_bytes(cr: &X224Cr) -> Vec<u8> {
    // TPKT(4) X.224(3) DST-SRC-REF(2) CLASS-OPT(1) PARAMS
    let mut params = Vec::new();
    if let Some(n) = cr.hl_proto {
        // RDP_NEG_REQ type=1 len=8: type(1) flags(1) len(2) selProto(4)
        params.push(0x01); // type RDP_NEG_REQ
        params.push(1); // flags
        params.extend_from_slice(&8u16.to_le_bytes());
        params.extend_from_slice(&n.protocols.to_le_bytes());
        params.push(n.flags);
    }
    let mut out = vec![0xE0]; // LI follows
                              // X.224: length, code CR=0xE0, dst-ref(2), src-ref(2), class(1)
    let mut x = vec![0xE0, 0x00, 0x00, 0x00, 0x00, 0x00];
    x[1] = (6 + params.len()) as u8; // LI = rest of TPDU
    x[4] = 0x00; // dst ref
    x[5] = 0x01; // src ref? keep simple
    out.append(&mut x);
    out.append(&mut params);
    // fix LI: total after LI byte
    out[1] = (out.len() - 2) as u8;
    let _ = cr;
    tpkt_wrap(&out)
}

/// Parse a negotiation-parameter list (the region after the fixed
/// X.224 header) looking for RDP_NEG_RSP (type 0x02). Each param is
/// type(1) flags(1) length(2 LE) value(length).
pub fn parse_neg_rsp(params: &[u8]) -> Result<Option<NegRsp>, RdpError> {
    let mut i = 0;
    while i + 4 <= params.len() {
        let ty = params[i];
        let len = u16::from_le_bytes([params[i + 2], params[i + 3]]) as usize;
        let val_start = i + 4;
        let val_end = val_start + len;
        if val_end > params.len() {
            return Err(RdpError::Truncated("neg-param"));
        }
        if ty == 0x02 && len >= 8 {
            let selected = u32::from_le_bytes(params[val_start..val_start + 4].try_into().unwrap());
            let failure =
                u32::from_le_bytes(params[val_start + 4..val_start + 8].try_into().unwrap());
            return Ok(Some(NegRsp { selected, failure }));
        }
        i = val_end;
    }
    Ok(None)
}

// ---------- MCS / GCC ----------

/// MCS channel IDs (well-known).
pub const MCS_GLOBAL_CHANNEL: u16 = 1003;
pub const MCS_USER_CHANNEL_BASE: u16 = 1001;

/// Security protocol negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProto {
    /// RDP standard security (client-side encryption only).
    Rdp,
    /// TLS (standard RDP security over SSL).
    Ssl,
    /// CredSSP / NLA (TLS + SPNEGO + creds).
    Hybrid,
    /// RDSTLS (RDSTLS protocol).
    Rdstls,
    /// No encryption.
    None,
}

impl SecurityProto {
    /// From negotiated protocol bits (RDP_NEG_REQ/ RSP selected).
    pub fn from_selected(bits: u32) -> Self {
        // PROTOCOL_HYBRID=2, SSL=1, HYBRID_EX=8, RDSTLS=4, RDSAAD=16
        if bits & 0x08 != 0 {
            Self::Hybrid // HYBRID_EX implies CredSSP
        } else if bits & 0x04 != 0 {
            Self::Rdstls
        } else if bits & 0x02 != 0 {
            Self::Hybrid
        } else if bits & 0x01 != 0 {
            Self::Ssl
        } else {
            Self::Rdp
        }
    }

    /// Bitmask for RDP_NEG_REQ.
    pub fn requested_bits(self) -> u32 {
        match self {
            Self::Rdp => 0,
            Self::Ssl => 0x01,
            Self::Hybrid => 0x02 | 0x08, // HYBRID | HYBRID_EX
            Self::Rdstls => 0x04,
            Self::None => 0,
        }
    }
}

/// Client core data (MS-RDPBCGR 2.2.1.3.2).
#[derive(Debug, Clone)]
pub struct ClientCoreData {
    pub version: u32,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub color_depth: u16,
    pub sas_sequence: u16,
    pub keyboard_layout: u32,
    pub client_build: u32,
    pub client_name: String,
    pub keyboard_type: u8,
    pub keyboard_subtype: u8,
    pub keyboard_function_key: u8,
    pub ime_file_name: String,
    pub post_beta2_color_depth: u16,
    pub client_product_id: u16,
    pub serial_number: u32,
    pub high_color_depth: u16,
    pub supported_color_depths: u16,
    pub early_capability_flags: u16,
    pub client_dig_product_id: String,
    pub connection_type: u8,
    pub pad: u8,
    pub server_selected_protocol: u32,
    pub desktop_physical_width: u32,
    pub desktop_physical_height: u32,
    pub desktop_orientation: u16,
    pub desktop_scale_factor: u16,
    pub device_scale_factor: u8,
}

impl Default for ClientCoreData {
    fn default() -> Self {
        Self {
            version: 0x00080004,
            desktop_width: 1920,
            desktop_height: 1080,
            color_depth: 24,
            sas_sequence: 0xAA,
            keyboard_layout: 0x0409,
            client_build: 0,
            client_name: String::new(),
            keyboard_type: 4,
            keyboard_subtype: 0,
            keyboard_function_key: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: 24,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: 24,
            supported_color_depths: 0x000E, // 8/15/16/24 bpp
            early_capability_flags: 0,
            client_dig_product_id: String::new(),
            connection_type: 0,
            pad: 0,
            server_selected_protocol: 0,
            desktop_physical_width: 0,
            desktop_physical_height: 0,
            desktop_orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        }
    }
}

/// A static virtual channel definition in GCC blocks.
#[derive(Debug, Clone)]
pub struct VirtualChannelDef {
    /// Channel name (e.g. "cliprdr", "rdpsnd", "drdynvc").
    pub name: String,
    /// Options string (e.g. "high,high").
    pub options: String,
}

impl VirtualChannelDef {
    /// Parse GCC channel-def options "a,b,c" → fields.
    pub fn option_fields(&self) -> Vec<&str> {
        self.options.split(',').map(str::trim).collect()
    }
}

/// Well-known virtual channels and their option strings.
pub const WELL_KNOWN_CHANNELS: &[(&str, &str)] = &[
    ("cliprdr", "high,high"),
    ("rdpsnd", "high,high"),
    ("rdpdr", "high,high,0"),
    ("drdynvc", "high,high"),
    ("rail", "high,high"),
    ("rdpefs", "high,high"),
    ("rdpgfx", "high,high"),
    ("urbdrc", "high,high"),
    ("tsmf", "high,high"),
];

/// GCC user data blocks summary (what we'd put in Connect-Initial).
#[derive(Debug, Clone, Default)]
pub struct GccUserData {
    pub client_core: ClientCoreData,
    /// security: selected protocol + encryption methods.
    pub security: Option<SecPkgInfo>,
    /// network auto-detect / monitoring data.
    pub net: Option<NetAutoDetect>,
    /// virtual channels.
    pub channels: Vec<VirtualChannelDef>,
    /// multitransport channel ids.
    pub multitransport: Option<Multitransport>,
}

#[derive(Debug, Clone, Default)]
pub struct SecPkgInfo {
    pub encryption_methods: u32,
    pub ext_enc_methods: u32,
}

#[derive(Debug, Clone, Default)]
pub struct NetAutoDetect {
    pub is_supported: bool,
    pub is_autodetect: bool,
    pub is_loaddetect: bool,
    pub is_termserv_detect: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Multitransport {
    pub is_supported: bool,
    pub pending_connections_limit: u16,
    pub max_request_size: u32,
}

// ---------- session state machine ----------

/// RDP client connection states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// TCP connected, about to send X.224 CR.
    X224Connect,
    /// Waiting for X.224 CC + optional RDP_NEG_RSP.
    Negotiate,
    /// MCS Connect-Initial sent, awaiting Connect-Response.
    McsConnect,
    /// MCS Attach User sent, awaiting Attach User Confirm.
    AttachUser,
    /// Channel Join sent for each channel.
    ChannelJoin,
    /// Client Info (CredSSP/SSL) exchange.
    ClientInfo,
    /// Licensing handshake.
    Licensing,
    /// Connected — data PDUs flowing.
    Active,
    /// Failed/closed.
    Closed,
}

impl ConnState {
    /// Legal next states.
    pub fn next(self) -> &'static [ConnState] {
        match self {
            Self::X224Connect => &[Self::Negotiate, Self::Closed],
            Self::Negotiate => &[Self::McsConnect, Self::Closed],
            Self::McsConnect => &[Self::AttachUser, Self::Closed],
            Self::AttachUser => &[Self::ChannelJoin, Self::Active, Self::Closed],
            Self::ChannelJoin => &[Self::ClientInfo, Self::Active, Self::Closed],
            Self::ClientInfo => &[Self::Licensing, Self::Active, Self::Closed],
            Self::Licensing => &[Self::Active, Self::Closed],
            Self::Active | Self::Closed => &[],
        }
    }

    pub fn can_transition_to(self, next: ConnState) -> bool {
        self.next().contains(&next)
    }
}

/// Per-connection model.
#[derive(Debug, Clone)]
pub struct RdpConnection {
    pub state: ConnState,
    /// Negotiated security protocol.
    pub security: SecurityProto,
    /// Server-selected protocol bits.
    pub server_selected: u32,
    /// Channels: name -> assigned channel id (0 = unjoined).
    pub channels: BTreeMap<String, u16>,
    /// GCC user data to send in Connect-Initial.
    pub gcc: GccUserData,
    /// Whether NLA credentials were supplied.
    pub nla: bool,
    /// Reconnect cookie / auto-reconnect info.
    pub reconnect_cookie: Option<Vec<u8>>,
    /// Diagnostics.
    pub notes: Vec<String>,
}

impl RdpConnection {
    pub fn new() -> Self {
        Self {
            state: ConnState::X224Connect,
            security: SecurityProto::Hybrid,
            server_selected: 0,
            channels: BTreeMap::new(),
            gcc: GccUserData::default(),
            nla: false,
            reconnect_cookie: None,
            notes: Vec::new(),
        }
    }

    /// Register a static virtual channel; assigns a provisional id
    /// (real ids come from server in Connect-Response).
    pub fn add_channel(&mut self, name: &str, options: &str) {
        self.channels.insert(name.to_string(), 0);
        self.gcc.channels.push(VirtualChannelDef {
            name: name.to_string(),
            options: options.to_string(),
        });
    }

    /// Add all well-known channels.
    pub fn add_well_known_channels(&mut self) {
        for (name, opts) in WELL_KNOWN_CHANNELS {
            self.add_channel(name, opts);
        }
    }

    /// Transition state, validating legality.
    pub fn transition(&mut self, next: ConnState) -> Result<(), RdpError> {
        if self.state.can_transition_to(next) {
            self.state = next;
            Ok(())
        } else {
            Err(RdpError::BadTransition {
                from: self.state,
                to: next,
            })
        }
    }

    /// Handle X.224 CC: extract NegRsp, pick security, move on.
    pub fn on_x224_cc(&mut self, payload: &[u8]) -> Result<(), RdpError> {
        if let Some(rsp) = parse_neg_rsp(payload)? {
            self.server_selected = rsp.selected;
            self.security = SecurityProto::from_selected(rsp.selected);
            self.notes
                .push(format!("negotiated security: {:?}", self.security));
        } else {
            // no negotiation response → standard RDP security
            self.security = SecurityProto::Rdp;
        }
        self.transition(ConnState::McsConnect)
    }

    /// After MCS Connect-Response: record channel ids.
    pub fn on_mcs_connect_response(
        &mut self,
        channel_ids: &[(String, u16)],
    ) -> Result<(), RdpError> {
        for (name, id) in channel_ids {
            self.channels.insert(name.clone(), *id);
        }
        self.transition(ConnState::AttachUser)
    }

    /// After Attach User Confirm → channel join phase (or active if
    /// no virtual channels).
    pub fn on_attach_user_confirm(&mut self) -> Result<(), RdpError> {
        if self.channels.is_empty() {
            self.transition(ConnState::Active)
        } else {
            self.transition(ConnState::ChannelJoin)
        }
    }

    /// After all channel joins → client-info exchange (CredSSP etc).
    pub fn finish_channel_joins(&mut self) -> Result<(), RdpError> {
        self.transition(ConnState::ClientInfo)
    }

    /// Client-info exchange done → licensing.
    pub fn on_client_info_done(&mut self) -> Result<(), RdpError> {
        self.transition(ConnState::Licensing)
    }

    /// Licensing done → active.
    pub fn complete(&mut self) -> Result<(), RdpError> {
        self.transition(ConnState::Active)
    }
}

impl Default for RdpConnection {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RdpError {
    Truncated(&'static str),
    BadVersion(u8),
    BadTransition {
        from: ConnState,
        to: ConnState,
    },
    NoChannel(String),
    /// MCS send-data indication for unknown channel.
    UnknownChannel(u16),
    /// PDU header declared a length inconsistent with the buffer.
    BadPduLength(u16),
}

impl std::fmt::Display for RdpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated(w) => write!(f, "truncated {w}"),
            Self::BadVersion(v) => write!(f, "bad TPKT version {v}"),
            Self::BadTransition { from, to } => write!(f, "bad transition {from:?} -> {to:?}"),
            Self::NoChannel(c) => write!(f, "channel not found: {c}"),
            Self::UnknownChannel(id) => write!(f, "unknown channel id {id}"),
            Self::BadPduLength(l) => write!(f, "bad pdu length {l}"),
        }
    }
}

impl std::error::Error for RdpError {}

// ---------- share control / data headers ----------

/// Share Control Header (MS-RDPBCGR 2.2.8.1.1.1): totalLength(2),
/// type(1, PDUTYPE1), pduSource(2), shareId(4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareControlHeader {
    /// Total PDU length in bytes including this header.
    pub total_length: u16,
    /// PDUTYPE1 byte.
    pub pdu_type: u8,
    /// Source id of the sending endpoint.
    pub pdu_source: u16,
    /// Share identifier.
    pub share_id: u32,
}

impl ShareControlHeader {
    /// Header size on the wire.
    pub const SIZE: usize = 9;

    /// Parse from a byte slice; error if truncated or length invalid.
    pub fn parse(buf: &[u8]) -> Result<Self, RdpError> {
        if buf.len() < Self::SIZE {
            return Err(RdpError::Truncated("share-control-header"));
        }
        let total_length = u16::from_le_bytes([buf[0], buf[1]]);
        if (total_length as usize) < Self::SIZE || total_length as usize > buf.len() {
            return Err(RdpError::BadPduLength(total_length));
        }
        Ok(Self {
            total_length,
            pdu_type: buf[2],
            pdu_source: u16::from_le_bytes([buf[3], buf[4]]),
            share_id: u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
        })
    }

    /// Serialize header fields (little-endian per spec).
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.total_length.to_le_bytes());
        out[2] = self.pdu_type;
        out[3..5].copy_from_slice(&self.pdu_source.to_le_bytes());
        out[5..9].copy_from_slice(&self.share_id.to_le_bytes());
        out
    }
}

/// Share Data Header (MS-RDPBCGR 2.2.8.1.1.2): shareId(4), pad(1),
/// streamId(1), uncompressedLength(2), pduType2(1),
/// compressedType(1), compressedLength(2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareDataHeader {
    pub share_id: u32,
    /// Stream id (low byte carries the channel id for VC data).
    pub stream_id: u8,
    pub uncompressed_length: u16,
    /// PDUTYPE2 byte.
    pub pdu_type2: u8,
    /// Compression type flags.
    pub compressed_type: u8,
    pub compressed_length: u16,
}

impl ShareDataHeader {
    pub const SIZE: usize = 18;

    pub fn parse(buf: &[u8]) -> Result<Self, RdpError> {
        if buf.len() < Self::SIZE {
            return Err(RdpError::Truncated("share-data-header"));
        }
        Ok(Self {
            share_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            stream_id: buf[5],
            uncompressed_length: u16::from_le_bytes([buf[6], buf[7]]),
            pdu_type2: buf[8],
            compressed_type: buf[9],
            compressed_length: u16::from_le_bytes([buf[10], buf[11]]),
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.share_id.to_le_bytes());
        out[5] = self.stream_id;
        out[6..8].copy_from_slice(&self.uncompressed_length.to_le_bytes());
        out[8] = self.pdu_type2;
        out[9] = self.compressed_type;
        out[10..12].copy_from_slice(&self.compressed_length.to_le_bytes());
        out
    }

    /// Whether this is virtual-channel data (PDUTYPE2 VC_STATIC/VC_DYNAMIC).
    pub fn is_virtual_channel(&self) -> bool {
        matches!(self.pdu_type2, 0x0E | 0x10)
    }
}

/// Share Data Header PDUTYPE2 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPdu {
    Update,
    Control,
    Synchronize,
    Pointer,
    ColorPointer,
    CachedPointer,
    NewPointer,
    LargePointer,
    /// Input events.
    Input,
    /// Virtual channel data (static/dynamic).
    VcStatic,
    VcDynamic,
    /// Other.
    Other(u8),
}

impl DataPdu {
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x02 => Self::Update,
            0x14 => Self::Control,
            0x1F => Self::Synchronize,
            0x01 => Self::Pointer,
            0x09 => Self::ColorPointer,
            0x0A => Self::CachedPointer,
            0x0B => Self::NewPointer,
            0x07 => Self::LargePointer,
            0x1C => Self::Input,
            0x0E => Self::VcStatic,
            0x10 => Self::VcDynamic,
            other => Self::Other(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpkt_roundtrip() {
        let payload = b"\x03\x00\x00\x0bhello";
        let wrapped = tpkt_wrap(payload);
        let (body, used) = tpkt_unwrap(&wrapped).unwrap();
        assert_eq!(body, payload);
        assert_eq!(used, wrapped.len());
        assert!(tpkt_unwrap(&[0x04, 0, 0, 4]).is_err()); // bad version
        assert!(tpkt_unwrap(&[1, 2]).is_err()); // truncated
    }

    #[test]
    fn neg_req_rsp() {
        // build CR with NLA+SSL request
        let cr = X224Cr {
            hl_proto: Some(NegReq {
                flags: 0,
                protocols: 0x0B,
            }), // SSL|HYBRID|HYBRID_EX
            ..Default::default()
        };
        let pkt = x224_cr_bytes(&cr);
        assert!(!pkt.is_empty());
        // params region: RDP_NEG_RSP type=0x02, len=8,
        // selected=HYBRID(2), failure=0
        let mut params = vec![0x02, 0x00];
        params.extend_from_slice(&8u16.to_le_bytes());
        params.extend_from_slice(&2u32.to_le_bytes());
        params.extend_from_slice(&0u32.to_le_bytes());
        let neg = parse_neg_rsp(&params).unwrap().unwrap();
        assert_eq!(neg.selected, 2);
        assert_eq!(
            SecurityProto::from_selected(neg.selected),
            SecurityProto::Hybrid
        );
    }

    #[test]
    fn security_proto_mapping() {
        assert_eq!(SecurityProto::from_selected(0x01), SecurityProto::Ssl);
        assert_eq!(SecurityProto::from_selected(0x0A), SecurityProto::Hybrid);
        assert_eq!(SecurityProto::from_selected(0x00), SecurityProto::Rdp);
        assert_eq!(SecurityProto::Hybrid.requested_bits() & 0x02, 0x02);
    }

    #[test]
    fn state_machine() {
        let mut c = RdpConnection::new();
        assert_eq!(c.state, ConnState::X224Connect);
        // can't jump straight to Active
        assert!(c.transition(ConnState::Active).is_err());
        c.transition(ConnState::Negotiate).unwrap();
        c.transition(ConnState::McsConnect).unwrap();
        c.transition(ConnState::AttachUser).unwrap();
        c.add_channel("cliprdr", "high,high");
        c.transition(ConnState::ChannelJoin).unwrap();
        c.finish_channel_joins().unwrap();
        c.on_client_info_done().unwrap();
        c.transition(ConnState::Active).unwrap();
        assert_eq!(c.state, ConnState::Active);
    }

    #[test]
    fn channels() {
        let mut c = RdpConnection::new();
        c.add_well_known_channels();
        assert!(c.channels.contains_key("cliprdr"));
        assert!(c.channels.contains_key("rdpgfx"));
        c.transition(ConnState::Negotiate).unwrap();
        c.transition(ConnState::McsConnect).unwrap();
        c.on_mcs_connect_response(&[("cliprdr".into(), 1004), ("rdpsnd".into(), 1005)])
            .unwrap();
        assert_eq!(c.channels["cliprdr"], 1004);
        c.on_attach_user_confirm().unwrap();
        assert_eq!(c.state, ConnState::ChannelJoin);
    }

    #[test]
    fn data_pdu_names() {
        assert_eq!(DataPdu::from_byte(0x1C), DataPdu::Input);
        assert_eq!(DataPdu::from_byte(0x0E), DataPdu::VcStatic);
        assert_eq!(DataPdu::from_byte(0x10), DataPdu::VcDynamic);
        assert!(matches!(DataPdu::from_byte(0xFF), DataPdu::Other(0xFF)));
    }

    #[test]
    fn gcc_defaults() {
        let c = ClientCoreData::default();
        assert_eq!(c.desktop_width, 1920);
        assert_eq!(c.color_depth, 24);
        assert!(c.supported_color_depths & 0x02 != 0); // 16bpp bit
    }
}
