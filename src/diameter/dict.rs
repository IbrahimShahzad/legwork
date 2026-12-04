//! Static Diameter dictionary: AVP names and kinds, enumeration names and
//! command abbreviations.
//!
//! Sources: RFC 6733 (base), RFC 4006 (credit control), RFC 7155 (NASREQ),
//! RFC 4590 (digest), 3GPP TS 29.229 (Cx/Dx), TS 29.329 (Sh), TS 29.214
//! (Rx), TS 29.212 (Gx), TS 32.299 (Ro/Rf), TS 29.061 and the shared AVPs
//! of TS 29.230, ETSI ES 283 034 (e4).

/// The 3GPP vendor id (IANA enterprise number).
pub const VENDOR_3GPP: u32 = 10415;
/// The ETSI vendor id (IANA enterprise number).
pub const VENDOR_ETSI: u32 = 13019;

/// How the data of an AVP is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvpKind {
    Grouped,
    /// UTF8String, DiameterIdentity, DiameterURI and IPFilterRule.
    Utf8,
    Unsigned32,
    Unsigned64,
    Integer32,
    Integer64,
    Enumerated,
    Address,
    Time,
    OctetString,
}

/// A dictionary entry for one AVP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvpDef {
    pub name: &'static str,
    pub kind: AvpKind,
}

use AvpKind::{
    Address, Enumerated, Grouped, Integer32, Integer64, OctetString, Time, Unsigned32, Unsigned64,
    Utf8,
};

/// Base protocol, credit control, NASREQ and digest AVPs (vendor id absent).
fn base_avp(code: u32) -> Option<(&'static str, AvpKind)> {
    Some(match code {
        // RFC 6733
        1 => ("User-Name", Utf8),
        25 => ("Class", OctetString),
        27 => ("Session-Timeout", Unsigned32),
        33 => ("Proxy-State", OctetString),
        44 => ("Acct-Session-Id", OctetString),
        50 => ("Acct-Multi-Session-Id", Utf8),
        55 => ("Event-Timestamp", Time),
        85 => ("Acct-Interim-Interval", Unsigned32),
        257 => ("Host-IP-Address", Address),
        258 => ("Auth-Application-Id", Unsigned32),
        259 => ("Acct-Application-Id", Unsigned32),
        260 => ("Vendor-Specific-Application-Id", Grouped),
        261 => ("Redirect-Host-Usage", Enumerated),
        262 => ("Redirect-Max-Cache-Time", Unsigned32),
        263 => ("Session-Id", Utf8),
        264 => ("Origin-Host", Utf8),
        265 => ("Supported-Vendor-Id", Unsigned32),
        266 => ("Vendor-Id", Unsigned32),
        267 => ("Firmware-Revision", Unsigned32),
        268 => ("Result-Code", Unsigned32),
        269 => ("Product-Name", Utf8),
        270 => ("Session-Binding", Unsigned32),
        271 => ("Session-Server-Failover", Enumerated),
        272 => ("Multi-Round-Time-Out", Unsigned32),
        273 => ("Disconnect-Cause", Enumerated),
        274 => ("Auth-Request-Type", Enumerated),
        276 => ("Auth-Grace-Period", Unsigned32),
        277 => ("Auth-Session-State", Enumerated),
        278 => ("Origin-State-Id", Unsigned32),
        279 => ("Failed-AVP", Grouped),
        280 => ("Proxy-Host", Utf8),
        281 => ("Error-Message", Utf8),
        282 => ("Route-Record", Utf8),
        283 => ("Destination-Realm", Utf8),
        284 => ("Proxy-Info", Grouped),
        285 => ("Re-Auth-Request-Type", Enumerated),
        287 => ("Accounting-Sub-Session-Id", Unsigned64),
        291 => ("Authorization-Lifetime", Unsigned32),
        292 => ("Redirect-Host", Utf8),
        293 => ("Destination-Host", Utf8),
        294 => ("Error-Reporting-Host", Utf8),
        295 => ("Termination-Cause", Enumerated),
        296 => ("Origin-Realm", Utf8),
        297 => ("Experimental-Result", Grouped),
        298 => ("Experimental-Result-Code", Unsigned32),
        299 => ("Inband-Security-Id", Unsigned32),
        480 => ("Accounting-Record-Type", Enumerated),
        483 => ("Accounting-Realtime-Required", Enumerated),
        485 => ("Accounting-Record-Number", Unsigned32),
        // RFC 7155
        8 => ("Framed-IP-Address", OctetString),
        30 => ("Called-Station-Id", Utf8),
        31 => ("Calling-Station-Id", Utf8),
        96 => ("Framed-Interface-Id", Unsigned64),
        97 => ("Framed-IPv6-Prefix", OctetString),
        // RFC 4590
        104 => ("Digest-Realm", Utf8),
        110 => ("Digest-Qop", Utf8),
        111 => ("Digest-Algorithm", Utf8),
        121 => ("Digest-HA1", Utf8),
        // RFC 4006
        411 => ("CC-Correlation-Id", OctetString),
        412 => ("CC-Input-Octets", Unsigned64),
        413 => ("CC-Money", Grouped),
        414 => ("CC-Output-Octets", Unsigned64),
        415 => ("CC-Request-Number", Unsigned32),
        416 => ("CC-Request-Type", Enumerated),
        417 => ("CC-Service-Specific-Units", Unsigned64),
        418 => ("CC-Session-Failover", Enumerated),
        419 => ("CC-Sub-Session-Id", Unsigned64),
        420 => ("CC-Time", Unsigned32),
        421 => ("CC-Total-Octets", Unsigned64),
        422 => ("Check-Balance-Result", Enumerated),
        423 => ("Cost-Information", Grouped),
        424 => ("Cost-Unit", Utf8),
        425 => ("Currency-Code", Unsigned32),
        426 => ("Credit-Control", Enumerated),
        427 => ("Credit-Control-Failure-Handling", Enumerated),
        428 => ("Direct-Debiting-Failure-Handling", Enumerated),
        429 => ("Exponent", Integer32),
        430 => ("Final-Unit-Indication", Grouped),
        431 => ("Granted-Service-Unit", Grouped),
        432 => ("Rating-Group", Unsigned32),
        433 => ("Redirect-Address-Type", Enumerated),
        434 => ("Redirect-Server", Grouped),
        435 => ("Redirect-Server-Address", Utf8),
        436 => ("Requested-Action", Enumerated),
        437 => ("Requested-Service-Unit", Grouped),
        438 => ("Restriction-Filter-Rule", Utf8),
        439 => ("Service-Identifier", Unsigned32),
        440 => ("Service-Parameter-Info", Grouped),
        441 => ("Service-Parameter-Type", Unsigned32),
        442 => ("Service-Parameter-Value", OctetString),
        443 => ("Subscription-Id", Grouped),
        444 => ("Subscription-Id-Data", Utf8),
        445 => ("Unit-Value", Grouped),
        446 => ("Used-Service-Unit", Grouped),
        447 => ("Value-Digits", Integer64),
        448 => ("Validity-Time", Unsigned32),
        449 => ("Final-Unit-Action", Enumerated),
        450 => ("Subscription-Id-Type", Enumerated),
        451 => ("Tariff-Time-Change", Time),
        452 => ("Tariff-Change-Usage", Enumerated),
        453 => ("G-S-U-Pool-Identifier", Unsigned32),
        454 => ("CC-Unit-Type", Enumerated),
        455 => ("Multiple-Services-Indicator", Enumerated),
        456 => ("Multiple-Services-Credit-Control", Grouped),
        457 => ("G-S-U-Pool-Reference", Grouped),
        458 => ("User-Equipment-Info", Grouped),
        459 => ("User-Equipment-Info-Type", Enumerated),
        460 => ("User-Equipment-Info-Value", OctetString),
        461 => ("Service-Context-Id", Utf8),
        _ => return None,
    })
}

/// 3GPP vendor-specific AVPs for Cx/Dx, Sh and the shared TS 29.061 and
/// TS 29.230 AVPs (vendor id 10415).
fn tgpp_core_avp(code: u32) -> Option<(&'static str, AvpKind)> {
    Some(match code {
        // TS 29.061
        1 => ("3GPP-IMSI", Utf8),
        2 => ("3GPP-Charging-Id", Unsigned32),
        3 => ("3GPP-PDP-Type", Enumerated),
        6 => ("3GPP-SGSN-Address", OctetString),
        7 => ("3GPP-GGSN-Address", OctetString),
        8 => ("3GPP-IMSI-MCC-MNC", Utf8),
        9 => ("3GPP-GGSN-MCC-MNC", Utf8),
        10 => ("3GPP-NSAPI", Utf8),
        12 => ("3GPP-Selection-Mode", Utf8),
        13 => ("3GPP-Charging-Characteristics", Utf8),
        18 => ("3GPP-SGSN-MCC-MNC", Utf8),
        21 => ("3GPP-RAT-Type", OctetString),
        22 => ("3GPP-User-Location-Info", OctetString),
        23 => ("3GPP-MS-TimeZone", OctetString),
        // TS 29.229 (Cx/Dx)
        600 => ("Visited-Network-Identifier", OctetString),
        601 => ("Public-Identity", Utf8),
        602 => ("Server-Name", Utf8),
        603 => ("Server-Capabilities", Grouped),
        604 => ("Mandatory-Capability", Unsigned32),
        605 => ("Optional-Capability", Unsigned32),
        // OctetString on the wire, carrying the UTF-8 XML of TS 29.228.
        606 => ("User-Data", Utf8),
        607 => ("SIP-Number-Auth-Items", Unsigned32),
        608 => ("SIP-Authentication-Scheme", Utf8),
        609 => ("SIP-Authenticate", OctetString),
        610 => ("SIP-Authorization", OctetString),
        611 => ("SIP-Authentication-Context", OctetString),
        612 => ("SIP-Auth-Data-Item", Grouped),
        613 => ("SIP-Item-Number", Unsigned32),
        614 => ("Server-Assignment-Type", Enumerated),
        615 => ("Deregistration-Reason", Grouped),
        616 => ("Reason-Code", Enumerated),
        617 => ("Reason-Info", Utf8),
        618 => ("Charging-Information", Grouped),
        619 => ("Primary-Event-Charging-Function-Name", Utf8),
        620 => ("Secondary-Event-Charging-Function-Name", Utf8),
        621 => ("Primary-Charging-Collection-Function-Name", Utf8),
        622 => ("Secondary-Charging-Collection-Function-Name", Utf8),
        623 => ("User-Authorization-Type", Enumerated),
        624 => ("User-Data-Already-Available", Enumerated),
        625 => ("Confidentiality-Key", OctetString),
        626 => ("Integrity-Key", OctetString),
        628 => ("Supported-Features", Grouped),
        629 => ("Feature-List-ID", Unsigned32),
        630 => ("Feature-List", Unsigned32),
        631 => ("Supported-Applications", Grouped),
        632 => ("Associated-Identities", Grouped),
        633 => ("Originating-Request", Enumerated),
        634 => ("Wildcarded-Public-Identity", Utf8),
        635 => ("SIP-Digest-Authenticate", Grouped),
        637 => ("UAR-Flags", Unsigned32),
        638 => ("Loose-Route-Indication", Enumerated),
        639 => ("SCSCF-Restoration-Info", Grouped),
        640 => ("Path", OctetString),
        641 => ("Contact", OctetString),
        642 => ("Subscription-Info", Grouped),
        643 => ("Call-ID-SIP-Header", OctetString),
        644 => ("From-SIP-Header", OctetString),
        645 => ("To-SIP-Header", OctetString),
        646 => ("Record-Route", OctetString),
        647 => ("Associated-Registered-Identities", Grouped),
        648 => ("Multiple-Registration-Indication", Enumerated),
        649 => ("Restoration-Info", Grouped),
        650 => ("Session-Priority", Enumerated),
        651 => ("Identity-with-Emergency-Registration", Grouped),
        652 => ("Priviledged-Sender-Indication", Enumerated),
        653 => ("LIA-Flags", Unsigned32),
        654 => ("Initial-CSeq-Sequence-Number", Unsigned32),
        655 => ("SAR-Flags", Unsigned32),
        // TS 29.329 (Sh)
        700 => ("User-Identity", Grouped),
        701 => ("MSISDN", OctetString),
        // OctetString on the wire, carrying the UTF-8 XML of TS 29.328.
        702 => ("User-Data", Utf8),
        703 => ("Data-Reference", Enumerated),
        704 => ("Service-Indication", OctetString),
        705 => ("Subs-Req-Type", Enumerated),
        706 => ("Requested-Domain", Enumerated),
        707 => ("Current-Location", Enumerated),
        708 => ("Identity-Set", Enumerated),
        709 => ("Expiry-Time", Time),
        710 => ("Send-Data-Indication", Enumerated),
        711 => ("DSAI-Tag", OctetString),
        712 => ("One-Time-Notification", Enumerated),
        713 => ("Requested-Nodes", Unsigned32),
        714 => ("Serving-Node-Indication", Enumerated),
        715 => ("Repository-Data-ID", Grouped),
        716 => ("Sequence-Number", Unsigned32),
        719 => ("UDR-Flags", Unsigned32),
        720 => ("Call-Reference-Info", Grouped),
        721 => ("Call-Reference-Number", OctetString),
        722 => ("AS-Number", OctetString),
        // TS 29.272, shared through TS 29.230
        1407 => ("Visited-PLMN-Id", OctetString),
        _ => return None,
    })
}

/// 3GPP vendor-specific AVPs for Rx and Gx (vendor id 10415).
fn tgpp_policy_avp(code: u32) -> Option<(&'static str, AvpKind)> {
    Some(match code {
        // TS 29.214 (Rx)
        500 => ("Abort-Cause", Enumerated),
        501 => ("Access-Network-Charging-Address", Address),
        502 => ("Access-Network-Charging-Identifier", Grouped),
        503 => ("Access-Network-Charging-Identifier-Value", OctetString),
        504 => ("AF-Application-Identifier", OctetString),
        505 => ("AF-Charging-Identifier", OctetString),
        506 => ("Authorization-Token", OctetString),
        507 => ("Flow-Description", Utf8),
        508 => ("Flow-Grouping", Grouped),
        509 => ("Flow-Number", Unsigned32),
        510 => ("Flows", Grouped),
        511 => ("Flow-Status", Enumerated),
        512 => ("Flow-Usage", Enumerated),
        513 => ("Specific-Action", Enumerated),
        515 => ("Max-Requested-Bandwidth-DL", Unsigned32),
        516 => ("Max-Requested-Bandwidth-UL", Unsigned32),
        517 => ("Media-Component-Description", Grouped),
        518 => ("Media-Component-Number", Unsigned32),
        519 => ("Media-Sub-Component", Grouped),
        520 => ("Media-Type", Enumerated),
        521 => ("RR-Bandwidth", Unsigned32),
        522 => ("RS-Bandwidth", Unsigned32),
        523 => ("SIP-Forking-Indication", Enumerated),
        524 => ("Codec-Data", OctetString),
        525 => ("Service-URN", OctetString),
        526 => ("Acceptable-Service-Info", Grouped),
        527 => ("Service-Info-Status", Enumerated),
        528 => ("MPS-Identifier", OctetString),
        529 => ("AF-Signalling-Protocol", Enumerated),
        531 => ("Sponsor-Identity", Utf8),
        532 => ("Application-Service-Provider-Identity", Utf8),
        533 => ("Rx-Request-Type", Enumerated),
        534 => ("Min-Requested-Bandwidth-DL", Unsigned32),
        535 => ("Min-Requested-Bandwidth-UL", Unsigned32),
        536 => ("Required-Access-Info", Enumerated),
        537 => ("IP-Domain-Id", OctetString),
        // TS 29.212 (Gx)
        1000 => ("Bearer-Usage", Enumerated),
        1001 => ("Charging-Rule-Install", Grouped),
        1002 => ("Charging-Rule-Remove", Grouped),
        1003 => ("Charging-Rule-Definition", Grouped),
        1004 => ("Charging-Rule-Base-Name", Utf8),
        1005 => ("Charging-Rule-Name", OctetString),
        1006 => ("Event-Trigger", Enumerated),
        1007 => ("Metering-Method", Enumerated),
        1008 => ("Offline", Enumerated),
        1009 => ("Online", Enumerated),
        1010 => ("Precedence", Unsigned32),
        1011 => ("Reporting-Level", Enumerated),
        1012 => ("TFT-Filter", Utf8),
        1013 => ("TFT-Packet-Filter-Information", Grouped),
        1014 => ("ToS-Traffic-Class", OctetString),
        1015 => ("PDP-Session-Operation", Enumerated),
        1016 => ("QoS-Information", Grouped),
        1018 => ("Charging-Rule-Report", Grouped),
        1019 => ("PCC-Rule-Status", Enumerated),
        1020 => ("Bearer-Identifier", OctetString),
        1021 => ("Bearer-Operation", Enumerated),
        1022 => ("Access-Network-Charging-Identifier-Gx", Grouped),
        1023 => ("Bearer-Control-Mode", Enumerated),
        1024 => ("Network-Request-Support", Enumerated),
        1025 => ("Guaranteed-Bitrate-DL", Unsigned32),
        1026 => ("Guaranteed-Bitrate-UL", Unsigned32),
        1027 => ("IP-CAN-Type", Enumerated),
        1028 => ("QoS-Class-Identifier", Enumerated),
        1031 => ("Rule-Failure-Code", Enumerated),
        1032 => ("RAT-Type", Enumerated),
        1033 => ("Event-Report-Indication", Grouped),
        1034 => ("Allocation-Retention-Priority", Grouped),
        1035 => ("CoA-IP-Address", Address),
        1036 => ("Tunnel-Header-Filter", Utf8),
        1037 => ("Tunnel-Header-Length", Unsigned32),
        1038 => ("Tunnel-Information", Grouped),
        1039 => ("CoA-Information", Grouped),
        1040 => ("APN-Aggregate-Max-Bitrate-DL", Unsigned32),
        1041 => ("APN-Aggregate-Max-Bitrate-UL", Unsigned32),
        1042 => ("Revalidation-Time", Time),
        1043 => ("Rule-Activation-Time", Time),
        1044 => ("Rule-Deactivation-Time", Time),
        1045 => ("Session-Release-Cause", Enumerated),
        1046 => ("Priority-Level", Unsigned32),
        1047 => ("Pre-emption-Capability", Enumerated),
        1048 => ("Pre-emption-Vulnerability", Enumerated),
        1049 => ("Default-EPS-Bearer-QoS", Grouped),
        1050 => ("AN-GW-Address", Address),
        1056 => ("Security-Parameter-Index", OctetString),
        1057 => ("Flow-Label", OctetString),
        1058 => ("Flow-Information", Grouped),
        1059 => ("Packet-Filter-Content", Utf8),
        1060 => ("Packet-Filter-Identifier", OctetString),
        1061 => ("Packet-Filter-Information", Grouped),
        1062 => ("Packet-Filter-Operation", Enumerated),
        1063 => ("Resource-Allocation-Notification", Enumerated),
        1066 => ("Monitoring-Key", OctetString),
        1067 => ("Usage-Monitoring-Information", Grouped),
        1068 => ("Usage-Monitoring-Level", Enumerated),
        1069 => ("Usage-Monitoring-Report", Enumerated),
        1070 => ("Usage-Monitoring-Support", Enumerated),
        1080 => ("Flow-Direction", Enumerated),
        1085 => ("Redirect-Information", Grouped),
        1086 => ("Redirect-Support", Enumerated),
        1088 => ("TDF-Application-Identifier", OctetString),
        1098 => ("Application-Detection-Information", Grouped),
        _ => return None,
    })
}

/// 3GPP vendor-specific AVPs for Ro/Rf (vendor id 10415).
fn tgpp_charging_avp(code: u32) -> Option<(&'static str, AvpKind)> {
    Some(match code {
        // TS 32.299 (Ro/Rf)
        823 => ("Event-Type", Grouped),
        824 => ("SIP-Method", Utf8),
        825 => ("Event", Utf8),
        826 => ("Content-Type", Utf8),
        827 => ("Content-Length", Unsigned32),
        828 => ("Content-Disposition", Utf8),
        829 => ("Role-Of-Node", Enumerated),
        830 => ("User-Session-Id", Utf8),
        831 => ("Calling-Party-Address", Utf8),
        832 => ("Called-Party-Address", Utf8),
        833 => ("Time-Stamps", Grouped),
        834 => ("SIP-Request-Timestamp", Time),
        835 => ("SIP-Response-Timestamp", Time),
        836 => ("Application-Server", Utf8),
        837 => ("Application-Provided-Called-Party-Address", Utf8),
        838 => ("Inter-Operator-Identifier", Grouped),
        839 => ("Originating-IOI", Utf8),
        840 => ("Terminating-IOI", Utf8),
        841 => ("IMS-Charging-Identifier", Utf8),
        842 => ("SDP-Session-Description", Utf8),
        843 => ("SDP-Media-Component", Grouped),
        844 => ("SDP-Media-Name", Utf8),
        845 => ("SDP-Media-Description", Utf8),
        846 => ("CG-Address", Address),
        847 => ("GGSN-Address", Address),
        848 => ("Served-Party-IP-Address", Address),
        849 => ("Authorised-QoS", Utf8),
        850 => ("Application-Server-Information", Grouped),
        851 => ("Trunk-Group-Id", Grouped),
        852 => ("Incoming-Trunk-Group-Id", Utf8),
        853 => ("Outgoing-Trunk-Group-Id", Utf8),
        854 => ("Bearer-Service", OctetString),
        855 => ("Service-Id", Utf8),
        856 => ("Associated-URI", Utf8),
        857 => ("Charged-Party", Utf8),
        861 => ("Cause-Code", Integer32),
        862 => ("Node-Functionality", Enumerated),
        863 => ("Service-Specific-Data", Utf8),
        864 => ("Originator", Enumerated),
        865 => ("PS-Furnish-Charging-Information", Grouped),
        866 => ("PS-Free-Format-Data", OctetString),
        867 => ("PS-Append-Free-Format-Data", Enumerated),
        868 => ("Time-Quota-Threshold", Unsigned32),
        869 => ("Volume-Quota-Threshold", Unsigned32),
        871 => ("Quota-Holding-Time", Unsigned32),
        872 => ("Reporting-Reason", Enumerated),
        873 => ("Service-Information", Grouped),
        874 => ("PS-Information", Grouped),
        876 => ("IMS-Information", Grouped),
        881 => ("Quota-Consumption-Time", Unsigned32),
        882 => ("Media-Initiator-Flag", Enumerated),
        886 => ("Originator-Address", Grouped),
        888 => ("Expires", Unsigned32),
        889 => ("Message-Body", Grouped),
        897 => ("Address-Data", Utf8),
        898 => ("Address-Domain", Grouped),
        899 => ("Address-Type", Enumerated),
        1200 => ("Domain-Name", Utf8),
        1201 => ("Recipient-Address", Grouped),
        1227 => ("PDP-Address", Address),
        1228 => ("SGSN-Address", Address),
        1247 => ("PDP-Context-Type", Enumerated),
        1249 => ("Service-Specific-Info", Grouped),
        1250 => ("Called-Asserted-Identity", Utf8),
        1251 => ("Requested-Party-Address", Utf8),
        1257 => ("Service-Specific-Type", Unsigned32),
        1258 => ("Event-Charging-TimeStamp", Time),
        1263 => ("Access-Network-Information", OctetString),
        1272 => ("Early-Media-Description", Grouped),
        1273 => ("SDP-TimeStamps", Grouped),
        1274 => ("SDP-Offer-Timestamp", Time),
        1275 => ("SDP-Answer-Timestamp", Time),
        1276 => ("AF-Correlation-Information", Grouped),
        1278 => ("Offline-Charging", Grouped),
        1281 => ("IMS-Communication-Service-Identifier", Utf8),
        2023 => ("Carrier-Select-Routing-Information", Utf8),
        2024 => ("Number-Portability-Routing-Information", Utf8),
        2030 => ("MMTel-Information", Grouped),
        2033 => ("Subscriber-Role", Enumerated),
        2035 => ("Associated-Party-Address", Utf8),
        2036 => ("SDP-Type", Enumerated),
        2037 => ("Change-Condition", Integer32),
        2038 => ("Change-Time", Time),
        2039 => ("Diagnostics", Integer32),
        2040 => ("Service-Data-Container", Grouped),
        2041 => ("Start-Time", Time),
        2042 => ("Stop-Time", Time),
        2043 => ("Time-First-Usage", Time),
        2044 => ("Time-Last-Usage", Time),
        2045 => ("Time-Usage", Unsigned32),
        2046 => ("Traffic-Data-Volumes", Grouped),
        2047 => ("Serving-Node-Type", Enumerated),
        2048 => ("Supplementary-Service", Grouped),
        2050 => ("PDN-Connection-Charging-ID", Unsigned32),
        2051 => ("Dynamic-Address-Flag", Enumerated),
        2055 => ("AoC-Request-Type", Enumerated),
        2064 => ("Node-Id", Utf8),
        2301 => ("SIP-Request-Timestamp-Fraction", Unsigned32),
        2302 => ("SIP-Response-Timestamp-Fraction", Unsigned32),
        2303 => ("Online-Charging-Flag", Enumerated),
        2304 => ("CUG-Information", OctetString),
        2320 => ("Outgoing-Session-Id", Utf8),
        2321 => ("Initial-IMS-Charging-Identifier", Utf8),
        2702 => ("Status-AS-Code", Enumerated),
        2711 => ("Related-IMS-Charging-Identifier", Utf8),
        2713 => ("IMS-Visited-Network-Identifier", Utf8),
        3401 => ("Reason-Header", Utf8),
        3402 => ("Instance-Id", Utf8),
        _ => return None,
    })
}

/// ETSI vendor-specific AVPs (vendor id 13019, ES 283 034).
fn etsi_avp(code: u32) -> Option<(&'static str, AvpKind)> {
    Some(match code {
        301 => ("Address-Realm", OctetString),
        302 => ("Logical-Access-Id", OctetString),
        313 => ("Physical-Access-Id", Utf8),
        500 => ("Line-Identifier", OctetString),
        _ => return None,
    })
}

/// Looks up an AVP by code and optional vendor id.
pub fn avp(code: u32, vendor: Option<u32>) -> Option<AvpDef> {
    let found = match vendor {
        None => base_avp(code),
        Some(VENDOR_3GPP) => tgpp_core_avp(code)
            .or_else(|| tgpp_policy_avp(code))
            .or_else(|| tgpp_charging_avp(code)),
        Some(VENDOR_ETSI) => etsi_avp(code),
        Some(_) => None,
    };
    found.map(|(name, kind)| AvpDef { name, kind })
}

/// Long command name without Request/Answer (RFC 6733, RFC 4006, TS 29.229,
/// TS 29.329).
pub fn command_name(code: u32) -> Option<&'static str> {
    Some(match code {
        257 => "Capabilities-Exchange",
        258 => "Re-Auth",
        265 => "AA",
        271 => "Accounting",
        272 => "Credit-Control",
        274 => "Abort-Session",
        275 => "Session-Termination",
        280 => "Device-Watchdog",
        282 => "Disconnect-Peer",
        300 => "User-Authorization",
        301 => "Server-Assignment",
        302 => "Location-Info",
        303 => "Multimedia-Auth",
        304 => "Registration-Termination",
        305 => "Push-Profile",
        306 => "User-Data",
        307 => "Profile-Update",
        308 => "Subscribe-Notifications",
        309 => "Push-Notification",
        _ => return None,
    })
}

/// Name of a Diameter application id (IANA registry, 3GPP TS 29.230).
pub fn application_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0 => "Diameter Common Messages",
        3 => "Diameter Base Accounting",
        4 => "Diameter Credit Control",
        16_777_216 => "3GPP Cx",
        16_777_217 => "3GPP Sh",
        16_777_236 => "3GPP Rx",
        16_777_238 => "3GPP Gx",
        _ => return None,
    })
}

/// Base protocol and credit control enumeration names (RFC 6733, RFC 4006).
fn base_enum(code: u32, value: i64) -> Option<&'static str> {
    Some(match (code, value) {
        (261, 0) => "DONT_CACHE",
        (261, 1) => "ALL_SESSION",
        (261, 2) => "ALL_REALM",
        (261, 3) => "REALM_AND_APPLICATION",
        (261, 4) => "ALL_APPLICATION",
        (261, 5) => "ALL_HOST",
        (261, 6) => "ALL_USER",
        (271, 0) => "REFUSE_SERVICE",
        (271, 1) => "TRY_AGAIN",
        (271, 2) => "ALLOW_SERVICE",
        (271, 3) => "TRY_AGAIN_ALLOW_SERVICE",
        (273, 0) => "REBOOTING",
        (273, 1) => "BUSY",
        (273, 2) => "DO_NOT_WANT_TO_TALK_TO_YOU",
        (274, 1) => "AUTHENTICATE_ONLY",
        (274, 2) => "AUTHORIZE_ONLY",
        (274, 3) => "AUTHORIZE_AUTHENTICATE",
        (277, 0) => "STATE_MAINTAINED",
        (277, 1) => "NO_STATE_MAINTAINED",
        (285, 0) => "AUTHORIZE_ONLY",
        (285, 1) => "AUTHORIZE_AUTHENTICATE",
        (295, 1) => "DIAMETER_LOGOUT",
        (295, 2) => "DIAMETER_SERVICE_NOT_PROVIDED",
        (295, 3) => "DIAMETER_BAD_ANSWER",
        (295, 4) => "DIAMETER_ADMINISTRATIVE",
        (295, 5) => "DIAMETER_LINK_BROKEN",
        (295, 6) => "DIAMETER_AUTH_EXPIRED",
        (295, 7) => "DIAMETER_USER_MOVED",
        (295, 8) => "DIAMETER_SESSION_TIMEOUT",
        (416, 1) => "INITIAL_REQUEST",
        (416, 2) => "UPDATE_REQUEST",
        (416, 3) => "TERMINATION_REQUEST",
        (416, 4) => "EVENT_REQUEST",
        (418, 0) => "FAILOVER_NOT_SUPPORTED",
        (418, 1) => "FAILOVER_SUPPORTED",
        (422, 0) => "ENOUGH_CREDIT",
        (422, 1) => "NO_CREDIT",
        (426, 0) => "CREDIT_AUTHORIZATION",
        (426, 1) => "RE_AUTHORIZATION",
        (427, 0) => "TERMINATE",
        (427, 1) => "CONTINUE",
        (427, 2) => "RETRY_AND_TERMINATE",
        (428, 0) => "TERMINATE_OR_BUFFER",
        (428, 1) => "CONTINUE",
        (433, 0) => "IPv4_Address",
        (433, 1) => "IPv6_Address",
        (433, 2) => "URL",
        (433, 3) => "SIP_URI",
        (436, 0) => "DIRECT_DEBITING",
        (436, 1) => "REFUND_ACCOUNT",
        (436, 2) => "CHECK_BALANCE",
        (436, 3) => "PRICE_ENQUIRY",
        (449, 0) => "TERMINATE",
        (449, 1) => "REDIRECT",
        (449, 2) => "RESTRICT_ACCESS",
        (450, 0) => "END_USER_E164",
        (450, 1) => "END_USER_IMSI",
        (450, 2) => "END_USER_SIP_URI",
        (450, 3) => "END_USER_NAI",
        (450, 4) => "END_USER_PRIVATE",
        (452, 0) => "UNIT_BEFORE_TARIFF_CHANGE",
        (452, 1) => "UNIT_AFTER_TARIFF_CHANGE",
        (452, 2) => "UNIT_INDETERMINATE",
        (454, 0) => "TIME",
        (454, 1) => "MONEY",
        (454, 2) => "TOTAL-OCTETS",
        (454, 3) => "INPUT-OCTETS",
        (454, 4) => "OUTPUT-OCTETS",
        (454, 5) => "SERVICE-SPECIFIC-UNITS",
        (455, 0) => "MULTIPLE_SERVICES_NOT_SUPPORTED",
        (455, 1) => "MULTIPLE_SERVICES_SUPPORTED",
        (459, 0) => "IMEISV",
        (459, 1) => "MAC",
        (459, 2) => "EUI64",
        (459, 3) => "MODIFIED_EUI64",
        (480, 1) => "EVENT_RECORD",
        (480, 2) => "START_RECORD",
        (480, 3) => "INTERIM_RECORD",
        (480, 4) => "STOP_RECORD",
        (483, 1) => "DELIVER_AND_GRANT",
        (483, 2) => "GRANT_AND_STORE",
        (483, 3) => "GRANT_AND_LOSE",
        _ => return None,
    })
}

/// Node-Functionality names (TS 32.299).
const NODE_FUNCTIONALITY: [&str; 18] = [
    "S-CSCF",
    "P-CSCF",
    "I-CSCF",
    "MRFC",
    "MGCF",
    "BGCF",
    "AS",
    "IBCF",
    "S-GW",
    "P-GW",
    "HSGW",
    "E-CSCF",
    "MME",
    "TRF",
    "TF",
    "ATCF",
    "Proxy Function",
    "ePDG",
];

/// Reporting-Reason names (TS 32.299).
const REPORTING_REASON: [&str; 10] = [
    "THRESHOLD",
    "QHT",
    "FINAL",
    "QUOTA_EXHAUSTED",
    "VALIDITY_TIME",
    "OTHER_QUOTA_TYPE",
    "RATING_CONDITION_CHANGE",
    "FORCED_REAUTHORISATION",
    "POOL_EXHAUSTED",
    "UNUSED_QUOTA_TIMER",
];

/// Role-Of-Node names (TS 32.299).
const ROLE_OF_NODE: [&str; 3] = ["ORIGINATING_ROLE", "TERMINATING_ROLE", "FORWARDING_ROLE"];

/// Server-Assignment-Type names (TS 29.229 section 6.3.15).
const SERVER_ASSIGNMENT_TYPE: [&str; 15] = [
    "NO_ASSIGNMENT",
    "REGISTRATION",
    "RE_REGISTRATION",
    "UNREGISTERED_USER",
    "TIMEOUT_DEREGISTRATION",
    "USER_DEREGISTRATION",
    "TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME",
    "USER_DEREGISTRATION_STORE_SERVER_NAME",
    "ADMINISTRATIVE_DEREGISTRATION",
    "AUTHENTICATION_FAILURE",
    "AUTHENTICATION_TIMEOUT",
    "DEREGISTRATION_TOO_MUCH_DATA",
    "AAA_USER_DATA_REQUEST",
    "PGW_UPDATE",
    "RESTORATION",
];

/// Reason-Code names (TS 29.229 section 6.3.17).
const REASON_CODE: [&str; 4] = [
    "PERMANENT_TERMINATION",
    "NEW_SERVER_ASSIGNED",
    "SERVER_CHANGE",
    "REMOVE_S-CSCF",
];

/// User-Authorization-Type names (TS 29.229 section 6.3.24).
const USER_AUTHORIZATION_TYPE: [&str; 3] = [
    "REGISTRATION",
    "DE_REGISTRATION",
    "REGISTRATION_AND_CAPABILITIES",
];

/// Data-Reference names (TS 29.329 section 6.3.4); 1 to 9 and 20 are
/// not assigned.
const DATA_REFERENCE: [&str; 36] = [
    "RepositoryData",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "IMSPublicIdentity",
    "IMSUserState",
    "S-CSCFName",
    "InitialFilterCriteria",
    "LocationInformation",
    "UserState",
    "ChargingInformation",
    "MSISDN",
    "PSIActivation",
    "DSAI",
    "",
    "ServiceLevelTraceInfo",
    "IPAddressSecureBindingInformation",
    "ServicePriorityLevel",
    "SMSRegistrationInfo",
    "UEReachabilityForIP",
    "TADSinformation",
    "STN-SR",
    "UE-SRVCC-Capability",
    "ExtendedPriority",
    "CSRN",
    "ReferenceLocationInformation",
    "IMSI",
    "IMSPrivateUserIdentity",
    "IMEISV",
    "UE-5G-SRVCC-Capability",
];

/// Identity-Set names (TS 29.329 section 6.3.10).
const IDENTITY_SET: [&str; 4] = [
    "ALL_IDENTITIES",
    "REGISTERED_IDENTITIES",
    "IMPLICIT_IDENTITIES",
    "ALIAS_IDENTITIES",
];

/// Abort-Cause names (TS 29.214 section 5.3.1).
const ABORT_CAUSE: [&str; 5] = [
    "BEARER_RELEASED",
    "INSUFFICIENT_SERVER_RESOURCES",
    "INSUFFICIENT_BEARER_RESOURCES",
    "PS_TO_CS_HANDOVER",
    "SPONSORED_DATA_CONNECTIVITY_DISALLOWED",
];

/// Flow-Status names (TS 29.214 section 5.3.11).
const FLOW_STATUS: [&str; 5] = [
    "ENABLED-UPLINK",
    "ENABLED-DOWNLINK",
    "ENABLED",
    "DISABLED",
    "REMOVED",
];

/// Specific-Action names (TS 29.214 section 5.3.13).
const SPECIFIC_ACTION: [&str; 17] = [
    "SERVICE_INFORMATION_REQUEST",
    "CHARGING_CORRELATION_EXCHANGE",
    "INDICATION_OF_LOSS_OF_BEARER",
    "INDICATION_OF_RECOVERY_OF_BEARER",
    "INDICATION_OF_RELEASE_OF_BEARER",
    "INDICATION_OF_ESTABLISHMENT_OF_BEARER",
    "IP-CAN_CHANGE",
    "INDICATION_OF_OUT_OF_CREDIT",
    "INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION",
    "INDICATION_OF_FAILED_RESOURCES_ALLOCATION",
    "INDICATION_OF_LIMITED_PCC_DEPLOYMENT",
    "USAGE_REPORT",
    "ACCESS_NETWORK_INFO_REPORT",
    "INDICATION_OF_RECOVERY_FROM_LIMITED_PCC_DEPLOYMENT",
    "INDICATION_OF_ACCESS_NETWORK_INFO_REPORTING_FAILURE",
    "INDICATION_OF_TRANSFER_POLICY_EXPIRED",
    "PLMN_CHANGE",
];

/// Media-Type names (TS 29.214 section 5.3.19); OTHER (0xFFFFFFFF) decodes as -1.
const MEDIA_TYPE: [&str; 7] = [
    "AUDIO",
    "VIDEO",
    "DATA",
    "APPLICATION",
    "CONTROL",
    "TEXT",
    "MESSAGE",
];

/// Event-Trigger names (TS 29.212 section 5.3.7); 31 and 32 are not
/// assigned.
const EVENT_TRIGGER: [&str; 38] = [
    "SGSN_CHANGE",
    "QOS_CHANGE",
    "RAT_CHANGE",
    "TFT_CHANGE",
    "PLMN_CHANGE",
    "LOSS_OF_BEARER",
    "RECOVERY_OF_BEARER",
    "IP-CAN_CHANGE",
    "GW-PCEF-MALFUNCTION",
    "RESOURCES_LIMITATION",
    "MAX_NR_BEARERS_REACHED",
    "QOS_CHANGE_EXCEEDING_AUTHORIZATION",
    "RAI_CHANGE",
    "USER_LOCATION_CHANGE",
    "NO_EVENT_TRIGGERS",
    "OUT_OF_CREDIT",
    "REALLOCATION_OF_CREDIT",
    "REVALIDATION_TIMEOUT",
    "UE_IP_ADDRESS_ALLOCATE",
    "UE_IP_ADDRESS_RELEASE",
    "DEFAULT_EPS_BEARER_QOS_CHANGE",
    "AN_GW_CHANGE",
    "SUCCESSFUL_RESOURCE_ALLOCATION",
    "RESOURCE_MODIFICATION_REQUEST",
    "PGW_TRACE_CONTROL",
    "UE_TIME_ZONE_CHANGE",
    "TAI_CHANGE",
    "ECGI_CHANGE",
    "CHARGING_CORRELATION_EXCHANGE",
    "APN-AMBR_MODIFICATION_FAILURE",
    "USER_CSG_INFORMATION_CHANGE",
    "",
    "",
    "USAGE_REPORT",
    "DEFAULT-EPS-BEARER-QOS_MODIFICATION_FAILURE",
    "USER_CSG_HYBRID_SUBSCRIBED_INFORMATION_CHANGE",
    "USER_CSG_HYBRID_UNSUBSCRIBED_INFORMATION_CHANGE",
    "ROUTING_RULE_CHANGE",
];

/// IP-CAN-Type names (TS 29.212 section 5.3.27).
const IP_CAN_TYPE: [&str; 10] = [
    "3GPP-GPRS",
    "DOCSIS",
    "xDSL",
    "WiMAX",
    "3GPP2",
    "3GPP-EPS",
    "Non-3GPP-EPS",
    "FBA",
    "3GPP-5GS",
    "Non-3GPP-5GS",
];

/// Rule-Failure-Code names (TS 29.212 section 5.3.38), from 1.
const RULE_FAILURE_CODE: [&str; 18] = [
    "UNKNOWN_RULE_NAME",
    "RATING_GROUP_ERROR",
    "SERVICE_IDENTIFIER_ERROR",
    "GW/PCEF_MALFUNCTION",
    "RESOURCES_LIMITATION",
    "MAX_NR_BEARERS_REACHED",
    "UNKNOWN_BEARER_ID",
    "MISSING_BEARER_ID",
    "MISSING_FLOW_INFORMATION",
    "RESOURCE_ALLOCATION_FAILURE",
    "UNSUCCESSFUL_QOS_VALIDATION",
    "INCORRECT_FLOW_INFORMATION",
    "PS_TO_CS_HANDOVER",
    "TDF_APPLICATION_IDENTIFIER_ERROR",
    "NO_BEARER_BOUND",
    "FILTER_RESTRICTIONS",
    "AN_GW_FAILED",
    "MISSING_REDIRECT_SERVER_ADDRESS",
];

/// Address-Type names (TS 32.299).
const ADDRESS_TYPE: [&str; 8] = [
    "e-mail address",
    "MSISDN",
    "IPv4 Address",
    "IPv6 Address",
    "Numeric Shortcode",
    "Alphanumeric Shortcode",
    "Other",
    "IMSI",
];

/// Serving-Node-Type names (TS 32.299).
const SERVING_NODE_TYPE: [&str; 7] = ["SGSN", "PMIPSGW", "GTPSGW", "ePDG", "hSGW", "MME", "TWAN"];

/// The name at `value` in a table indexed from `first`; empty slots are
/// unassigned values.
fn indexed(table: &[&'static str], first: i64, value: i64) -> Option<&'static str> {
    usize::try_from(value.checked_sub(first)?)
        .ok()
        .and_then(|i| table.get(i))
        .copied()
        .filter(|name| !name.is_empty())
}

/// 3GPP enumerations that are dense runs of values.
fn tgpp_enum_table(code: u32) -> Option<(&'static [&'static str], i64)> {
    Some(match code {
        500 => (&ABORT_CAUSE, 0),
        511 => (&FLOW_STATUS, 0),
        513 => (&SPECIFIC_ACTION, 0),
        520 => (&MEDIA_TYPE, 0),
        614 => (&SERVER_ASSIGNMENT_TYPE, 0),
        616 => (&REASON_CODE, 0),
        623 => (&USER_AUTHORIZATION_TYPE, 0),
        703 => (&DATA_REFERENCE, 0),
        708 => (&IDENTITY_SET, 0),
        829 => (&ROLE_OF_NODE, 0),
        862 => (&NODE_FUNCTIONALITY, 0),
        872 => (&REPORTING_REASON, 0),
        899 => (&ADDRESS_TYPE, 0),
        1006 => (&EVENT_TRIGGER, 0),
        1027 => (&IP_CAN_TYPE, 0),
        1031 => (&RULE_FAILURE_CODE, 1),
        2047 => (&SERVING_NODE_TYPE, 0),
        _ => return None,
    })
}

/// 3GPP enumerations with few or sparse values (TS 29.061, TS 29.229,
/// TS 29.329, TS 29.214, TS 29.212, TS 32.299).
fn tgpp_enum_sparse(code: u32, value: i64) -> Option<&'static str> {
    Some(match (code, value) {
        (3, 0) => "IPv4",
        (3, 1) => "PPP",
        (3, 2) => "IPv6",
        (3, 3) => "IPv4v6",
        (3, 4) => "Non-IP",
        (512, 0) => "NO_INFORMATION",
        (512, 1) => "RTCP",
        (512, 2) => "AF_SIGNALLING",
        (520, -1) => "OTHER",
        (523, 0) => "SINGLE_DIALOGUE",
        (523, 1) => "SEVERAL_DIALOGUES",
        (527, 0) => "FINAL_SERVICE_INFORMATION",
        (527, 1) => "PRELIMINARY_SERVICE_INFORMATION",
        (529, 0) => "NO_INFORMATION",
        (529, 1) => "SIP",
        (533, 0) => "INITIAL_REQUEST",
        (533, 1) => "UPDATE_REQUEST",
        (533, 2) => "PCSCF_RESTORATION",
        (536, 0) => "USER_LOCATION",
        (536, 1) => "MS_TIME_ZONE",
        (624, 0) => "USER_DATA_NOT_AVAILABLE",
        (624, 1) => "USER_DATA_ALREADY_AVAILABLE",
        (633, 0) => "ORIGINATING",
        (638, 0) => "LOOSE_ROUTE_NOT_REQUIRED",
        (638, 1) => "LOOSE_ROUTE_REQUIRED",
        (648, 0) => "NOT_MULTIPLE_REGISTRATION",
        (648, 1) => "MULTIPLE_REGISTRATION",
        (650, 0) => "PRIORITY-0",
        (650, 1) => "PRIORITY-1",
        (650, 2) => "PRIORITY-2",
        (650, 3) => "PRIORITY-3",
        (650, 4) => "PRIORITY-4",
        (705, 0) => "Subscribe",
        (705, 1) => "Unsubscribe",
        (706, 0) => "CS-Domain",
        (706, 1) => "PS-Domain",
        (707, 0) => "DoNotNeedInitiateActiveLocationRetrieval",
        (707, 1) => "InitiateActiveLocationRetrieval",
        (710, 0) => "USER_DATA_NOT_REQUESTED",
        (710, 1) => "USER_DATA_REQUESTED",
        (712, 0) => "ONE_TIME_NOTIFICATION_REQUESTED",
        (714, 0) => "ONLY_SERVING_NODES_REQUIRED",
        (864, 0) => "Calling Party",
        (864, 1) => "Called Party",
        (867, 0) => "APPEND",
        (867, 1) => "OVERWRITE",
        (882, 0) => "called party",
        (882, 1) => "calling party",
        (882, 2) => "unknown",
        (1000, 0) => "GENERAL",
        (1000, 1) => "IMS_SIGNALLING",
        (1007, 0) => "DURATION",
        (1007, 1) => "VOLUME",
        (1007, 2) => "DURATION_VOLUME",
        (1007, 3) => "EVENT",
        (1008, 0) => "DISABLE_OFFLINE",
        (1008, 1) => "ENABLE_OFFLINE",
        (1009, 0) => "DISABLE_ONLINE",
        (1009, 1) => "ENABLE_ONLINE",
        (1011, 0) => "SERVICE_IDENTIFIER_LEVEL",
        (1011, 1) => "RATING_GROUP_LEVEL",
        (1011, 2) => "SPONSORED_CONNECTIVITY_LEVEL",
        (1015, 0) => "PDP-SESSION-TERMINATION",
        (1019, 0) => "ACTIVE",
        (1019, 1) => "INACTIVE",
        (1019, 2) => "TEMPORARILY_INACTIVE",
        (1021, 0) => "TERMINATION",
        (1021, 1) => "ESTABLISHMENT",
        (1021, 2) => "MODIFICATION",
        (1023, 0) => "UE_ONLY",
        (1023, 1) => "RESERVED",
        (1023, 2) => "UE_NW",
        (1024, 0) => "NETWORK_REQUEST NOT SUPPORTED",
        (1024, 1) => "NETWORK_REQUEST SUPPORTED",
        (1028, 1) => "QCI_1",
        (1028, 2) => "QCI_2",
        (1028, 3) => "QCI_3",
        (1028, 4) => "QCI_4",
        (1028, 5) => "QCI_5",
        (1028, 6) => "QCI_6",
        (1028, 7) => "QCI_7",
        (1028, 8) => "QCI_8",
        (1028, 9) => "QCI_9",
        (1032, 0) => "WLAN",
        (1032, 1) => "VIRTUAL",
        (1032, 1000) => "UTRAN",
        (1032, 1001) => "GERAN",
        (1032, 1002) => "GAN",
        (1032, 1003) => "HSPA_EVOLUTION",
        (1032, 1004) => "EUTRAN",
        (1032, 1005) => "EUTRAN-NB-IoT",
        (1032, 2000) => "CDMA2000_1X",
        (1032, 2001) => "HRPD",
        (1032, 2002) => "UMB",
        (1032, 2003) => "EHRPD",
        (1045, 0) => "UNSPECIFIED_REASON",
        (1045, 1) => "UE_SUBSCRIPTION_REASON",
        (1045, 2) => "INSUFFICIENT_SERVER_RESOURCES",
        (1045, 3) => "IP_CAN_SESSION_TERMINATION",
        (1045, 4) => "UE_IP_ADDRESS_RELEASE",
        (1047, 0) => "PRE-EMPTION_CAPABILITY_ENABLED",
        (1047, 1) => "PRE-EMPTION_CAPABILITY_DISABLED",
        (1048, 0) => "PRE-EMPTION_VULNERABILITY_ENABLED",
        (1048, 1) => "PRE-EMPTION_VULNERABILITY_DISABLED",
        (1062, 0) => "DELETION",
        (1062, 1) => "ADDITION",
        (1062, 2) => "MODIFICATION",
        (1063, 0) => "ENABLE_NOTIFICATION",
        (1068, 0) => "SESSION_LEVEL",
        (1068, 1) => "PCC_RULE_LEVEL",
        (1068, 2) => "ADC_RULE_LEVEL",
        (1069, 0) => "USAGE_MONITORING_REPORT_REQUIRED",
        (1070, 0) => "USAGE_MONITORING_DISABLED",
        (1080, 0) => "UNSPECIFIED",
        (1080, 1) => "DOWNLINK",
        (1080, 2) => "UPLINK",
        (1080, 3) => "BIDIRECTIONAL",
        (1086, 0) => "REDIRECTION_DISABLED",
        (1086, 1) => "REDIRECTION_ENABLED",
        (1247, 0) => "PRIMARY",
        (1247, 1) => "SECONDARY",
        (2033, 0) => "ORIGINATING",
        (2033, 1) => "TERMINATING",
        (2036, 0) => "SDP_OFFER",
        (2036, 1) => "SDP_ANSWER",
        (2051, 0) => "Static",
        (2051, 1) => "Dynamic",
        (2055, 0) => "AoC_NOT_REQUESTED",
        (2055, 1) => "AoC_FULL",
        (2055, 2) => "AoC_COST_ONLY",
        (2055, 3) => "AoC_TARIFF_ONLY",
        (2303, 0) => "ECF address not provided",
        (2303, 1) => "ECF address provided",
        (2702, 0) => "4xx",
        (2702, 1) => "5xx",
        (2702, 2) => "Timeout",
        _ => return None,
    })
}

/// 3GPP enumeration names.
fn tgpp_enum(code: u32, value: i64) -> Option<&'static str> {
    tgpp_enum_table(code)
        .and_then(|(table, first)| indexed(table, first, value))
        .or_else(|| tgpp_enum_sparse(code, value))
}

/// Name of an Enumerated AVP value, if the dictionary knows it.
pub fn enum_name(code: u32, vendor: Option<u32>, value: i64) -> Option<&'static str> {
    match vendor {
        None => base_enum(code, value),
        Some(VENDOR_3GPP) => tgpp_enum(code, value),
        Some(_) => None,
    }
}

/// Returns the usual abbreviation of a command (CCR, CCA, ...).
pub fn command_abbrev(code: u32, request: bool) -> Option<&'static str> {
    let (req, ans) = match code {
        257 => ("CER", "CEA"),
        258 => ("RAR", "RAA"),
        265 => ("AAR", "AAA"),
        271 => ("ACR", "ACA"),
        272 => ("CCR", "CCA"),
        274 => ("ASR", "ASA"),
        275 => ("STR", "STA"),
        280 => ("DWR", "DWA"),
        282 => ("DPR", "DPA"),
        300 => ("UAR", "UAA"),
        301 => ("SAR", "SAA"),
        302 => ("LIR", "LIA"),
        303 => ("MAR", "MAA"),
        304 => ("RTR", "RTA"),
        305 => ("PPR", "PPA"),
        306 => ("UDR", "UDA"),
        307 => ("PUR", "PUA"),
        308 => ("SNR", "SNA"),
        309 => ("PNR", "PNA"),
        _ => return None,
    };
    Some(if request { req } else { ans })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_base_and_vendor_avps() {
        assert_eq!(avp(263, None).map(|d| d.name), Some("Session-Id"));
        assert_eq!(
            avp(601, Some(VENDOR_3GPP)).map(|d| d.name),
            Some("Public-Identity")
        );
        assert_eq!(avp(601, None), None);
        assert_eq!(avp(263, Some(1)), None);
    }

    #[test]
    fn pins_cx_capability_codes() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(
            avp(600, v).map(|d| d.name),
            Some("Visited-Network-Identifier")
        );
        assert_eq!(
            avp(603, v).map(|d| (d.name, d.kind)),
            Some(("Server-Capabilities", Grouped))
        );
        assert_eq!(avp(604, v).map(|d| d.name), Some("Mandatory-Capability"));
        assert_eq!(avp(605, v).map(|d| d.name), Some("Optional-Capability"));
    }

    #[test]
    fn command_and_application_names() {
        assert_eq!(command_name(272), Some("Credit-Control"));
        assert_eq!(command_name(301), Some("Server-Assignment"));
        assert_eq!(command_name(9999), None);
        assert_eq!(application_name(4), Some("Diameter Credit Control"));
        assert_eq!(application_name(16_777_216), Some("3GPP Cx"));
        assert_eq!(application_name(77), None);
    }

    #[test]
    fn enumeration_names() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(enum_name(416, None, 1), Some("INITIAL_REQUEST"));
        assert_eq!(enum_name(416, None, 2), Some("UPDATE_REQUEST"));
        assert_eq!(enum_name(416, None, 99), None);
        assert_eq!(enum_name(829, v, 0), Some("ORIGINATING_ROLE"));
        assert_eq!(enum_name(862, v, 0), Some("S-CSCF"));
        assert_eq!(enum_name(862, v, 1), Some("P-CSCF"));
        assert_eq!(enum_name(872, v, 4), Some("VALIDITY_TIME"));
        assert_eq!(enum_name(872, v, -1), None);
        assert_eq!(enum_name(829, None, 0), None);
        assert_eq!(
            avp(872, v).map(|d| (d.name, d.kind)),
            Some(("Reporting-Reason", Enumerated))
        );
    }

    /// Name and kind of an AVP, for compact assertions.
    fn def(code: u32, vendor: Option<u32>) -> Option<(&'static str, AvpKind)> {
        avp(code, vendor).map(|d| (d.name, d.kind))
    }

    #[test]
    fn covers_cx_dx_avps() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(def(614, v), Some(("Server-Assignment-Type", Enumerated)));
        assert_eq!(enum_name(614, v, 1), Some("REGISTRATION"));
        assert_eq!(enum_name(614, v, 5), Some("USER_DEREGISTRATION"));
        assert_eq!(enum_name(614, v, 14), Some("RESTORATION"));
        assert_eq!(enum_name(624, v, 0), Some("USER_DATA_NOT_AVAILABLE"));
        assert_eq!(enum_name(624, v, 1), Some("USER_DATA_ALREADY_AVAILABLE"));
        assert_eq!(enum_name(616, v, 3), Some("REMOVE_S-CSCF"));
        assert_eq!(enum_name(623, v, 2), Some("REGISTRATION_AND_CAPABILITIES"));
        assert_eq!(def(606, v), Some(("User-Data", Utf8)));
        assert_eq!(def(639, v), Some(("SCSCF-Restoration-Info", Grouped)));
        assert_eq!(def(649, v), Some(("Restoration-Info", Grouped)));
        assert_eq!(def(635, v), Some(("SIP-Digest-Authenticate", Grouped)));
        assert_eq!(
            def(500, Some(VENDOR_ETSI)),
            Some(("Line-Identifier", OctetString))
        );
        assert_eq!(def(104, None), Some(("Digest-Realm", Utf8)));
        assert_eq!(def(8, None), Some(("Framed-IP-Address", OctetString)));
    }

    #[test]
    fn covers_sh_avps() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(def(715, v), Some(("Repository-Data-ID", Grouped)));
        assert_eq!(def(716, v), Some(("Sequence-Number", Unsigned32)));
        assert_eq!(def(702, v), Some(("User-Data", Utf8)));
        assert_eq!(enum_name(703, v, 0), Some("RepositoryData"));
        assert_eq!(enum_name(703, v, 13), Some("InitialFilterCriteria"));
        assert_eq!(enum_name(705, v, 1), Some("Unsubscribe"));
        assert_eq!(enum_name(708, v, 1), Some("REGISTERED_IDENTITIES"));
        assert_eq!(enum_name(710, v, 1), Some("USER_DATA_REQUESTED"));
    }

    #[test]
    fn covers_rx_and_gx_avps() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(def(1020, v), Some(("Bearer-Identifier", OctetString)));
        assert_eq!(def(1021, v), Some(("Bearer-Operation", Enumerated)));
        assert_eq!(def(1023, v), Some(("Bearer-Control-Mode", Enumerated)));
        assert_eq!(def(1026, v), Some(("Guaranteed-Bitrate-UL", Unsigned32)));
        assert_eq!(def(1042, v), Some(("Revalidation-Time", Time)));
        assert_eq!(enum_name(1006, v, 13), Some("USER_LOCATION_CHANGE"));
        assert_eq!(enum_name(1032, v, 1004), Some("EUTRAN"));
        assert_eq!(enum_name(1027, v, 5), Some("3GPP-EPS"));
        assert_eq!(enum_name(513, v, 2), Some("INDICATION_OF_LOSS_OF_BEARER"));
        assert_eq!(enum_name(520, v, 0), Some("AUDIO"));
        assert_eq!(enum_name(511, v, 2), Some("ENABLED"));
        assert_eq!(
            def(1034, v),
            Some(("Allocation-Retention-Priority", Grouped))
        );
    }

    #[test]
    fn covers_ro_rf_avps() {
        let v = Some(VENDOR_3GPP);
        assert_eq!(def(833, v), Some(("Time-Stamps", Grouped)));
        assert_eq!(def(874, v), Some(("PS-Information", Grouped)));
        assert_eq!(def(1272, v), Some(("Early-Media-Description", Grouped)));
        assert_eq!(def(1250, v), Some(("Called-Asserted-Identity", Utf8)));
        assert_eq!(def(836, v), Some(("Application-Server", Utf8)));
        assert_eq!(enum_name(2036, v, 1), Some("SDP_ANSWER"));
        assert_eq!(enum_name(454, None, 0), Some("TIME"));
        assert_eq!(enum_name(274, None, 3), Some("AUTHORIZE_AUTHENTICATE"));
        assert_eq!(def(447, None), Some(("Value-Digits", Integer64)));
        assert_eq!(def(2, v), Some(("3GPP-Charging-Id", Unsigned32)));
    }

    #[test]
    fn abbreviations() {
        assert_eq!(command_abbrev(272, true), Some("CCR"));
        assert_eq!(command_abbrev(272, false), Some("CCA"));
        assert_eq!(command_abbrev(9999, true), None);
    }
}
