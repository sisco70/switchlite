//! OUI prefix database and heuristic LAN device classification.

/// Resolves the manufacturer from a 3-byte MAC prefix (uppercase with `:`).
fn oui_vendor(prefix: &str) -> Option<&'static str> {
    match prefix {
        // Ubiquiti
        "8C:ED:E1" | "74:F9:2C" | "74:AC:B9" | "F0:9F:C2" | "FC:EC:DA" | "24:5A:4C"
        | "78:8A:20" | "B4:FB:E4" | "E0:63:DA" | "68:D7:9A" | "D0:21:F9" | "18:E8:29"
        | "44:D9:E7" | "AC:8B:A9" | "DC:9F:DB" | "9C:05:D6" | "28:70:4E" => Some("Ubiquiti"),
        // Apple
        "00:1C:B3" | "3C:06:30" | "A4:83:E7" | "F0:18:98" | "AC:BC:32" | "DC:A9:04"
        | "14:7D:DA" | "70:56:81" | "BC:D0:74" | "F4:5C:89" | "28:CF:DA" | "88:66:5A" => {
            Some("Apple")
        }
        // ASUS / ASUSTek
        "A8:5E:45" | "04:D4:C4" | "2C:FD:A1" | "4C:ED:FB" | "1C:87:2C" | "B0:6E:BF"
        | "F0:2F:74" | "04:42:1A" => Some("ASUSTek"),
        // Intel / Dell / Lenovo / HP / Realtek / Virtualization
        "00:1B:21" | "3C:FD:FE" | "A4:BF:01" | "94:C6:91" => Some("Intel"),
        "D8:9E:F3" | "F8:B1:56" | "18:66:DA" | "54:BF:64" => Some("Dell"),
        "98:FA:9B" | "50:7B:9D" | "C8:5B:76" => Some("Lenovo"),
        "3C:D9:2B" | "D4:C9:EF" | "B4:B5:2F" | "38:CA:84" => Some("HP"),
        "00:E0:4C" => Some("Realtek"),
        "18:69:45" => Some("Realtek 2.5GbE"),
        "52:54:00" => Some("QEMU/KVM"),
        "BC:24:11" => Some("Proxmox VE"),
        "00:0C:29" => Some("VMware"),
        // NAS / Homelab / SBC
        "00:11:32" | "90:09:D0" | "6C:1F:F7" => Some("Synology"),
        "00:08:9B" | "24:5E:BE" => Some("QNAP"),
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "2C:CF:67" | "D8:3A:DD" => Some("Raspberry Pi"),
        // Routers and networking (MikroTik, TP-Link, Zyxel, OPNsense, FRITZ!Box, Netgear, Cisco, TIM/Technicolor)
        "4C:5E:0C" | "D4:CA:6D" | "64:D1:54" | "C4:AD:34" | "18:FD:74" | "DC:2C:6E"
        | "48:A9:8A" => Some("MikroTik"),
        "50:C7:BF" | "B0:BE:76" | "98:DA:C4" | "C0:06:C3" => Some("TP-Link"),
        "FC:22:F4" | "F4:4D:5C" | "64:DD:68" | "00:13:49" | "5C:F4:AB" => Some("Zyxel"),
        "00:E2:69" => Some("Router / OPNsense"),
        "38:10:D5" | "CC:CE:1E" | "DC:39:6F" | "98:9B:CB" => Some("AVM FRITZ!Box"),
        "A4:2B:8C" | "20:E5:2A" | "C4:04:15" => Some("Netgear"),
        "00:1A:A1" | "F4:CF:E2" => Some("Cisco"),
        "A0:BD:CD" => Some("Technicolor"),
        "E8:BE:81" => Some("Sagemcom"),
        // IoT, Smart Home, TV, audio, and printers
        "24:6F:28" | "30:AE:A4" | "C8:C9:A3" | "A4:CF:12" | "E8:DB:84" => Some("Espressif IoT"),
        "EC:62:60" => Some("Shelly IoT"),
        "00:17:88" | "EC:B5:FA" => Some("Philips Hue"),
        "B8:E9:37" | "5C:AA:FD" | "78:28:CA" => Some("Sonos"),
        "00:A0:DE" => Some("Yamaha Audio"),
        "00:80:77" | "30:05:5C" => Some("Brother Printer"),
        "00:26:AB" => Some("Epson"),
        "50:EC:50" | "64:CC:2E" | "7C:49:EB" => Some("Xiaomi"),
        "D0:03:DF" | "B4:07:F9" | "AC:5F:3E" => Some("Samsung"),
        "54:60:09" | "F4:F5:D8" | "44:07:0B" => Some("Google"),
        "FC:F1:52" => Some("Sony"),
        "58:FD:B1" | "20:17:42" | "B4:B2:91" | "00:1E:B8" | "78:5D:C8" => Some("LG Electronics"),
        _ => None,
    }
}

/// Resolves the vendor from the MAC OUI prefix or detects private/virtual addresses.
pub fn lookup_vendor(mac: &str) -> String {
    let clean = mac.trim().replace('-', ":").to_ascii_uppercase();
    let Some(prefix) = clean.get(..8) else {
        return "Unknown".to_string();
    };
    if let Some(vendor) = oui_vendor(prefix) {
        return vendor.to_string();
    }
    // Check the locally-administered bit (random/private MACs or virtual interfaces)
    if matches!(clean.as_bytes().get(1), Some(b'2' | b'6' | b'A' | b'E')) {
        return "Private / Virtual MAC".to_string();
    }
    "Unknown".to_string()
}

/// Classifies the device role (gateway, switch, ap, tv, server, etc.) from vendor, hostname, and ports.
pub fn classify_device(vendor: &str, hostname: &str, open_ports: &str, is_gateway: bool) -> &'static str {
    if is_gateway {
        return "gateway";
    }
    let v = vendor.to_lowercase();
    let h = hostname.to_lowercase();
    let p = open_ports.to_lowercase();

    if h.contains("usw")
        || h.contains("switch")
        || h.contains("flex")
        || h.contains("tl-sg")
        || h.contains("xgs1")
        || h.contains("gs1")
        || h.contains("sg10")
    {
        return "switch";
    }
    if h.contains("uap")
        || h.contains("u6")
        || h.contains("u7")
        || h.contains("ap-")
        || h.contains("ap_")
        || h.contains("nwa")
        || h.contains("eap")
        || h.contains("wax")
        || h.contains("deco")
    {
        return "ap";
    }
    if v.contains("ubiquiti") {
        return "switch";
    }
    if v.contains("fritz")
        || v.contains("mikrotik")
        || v.contains("technicolor")
        || v.contains("sagemcom")
        || h.contains("router")
        || h.contains("gateway")
        || h.contains("opnsense")
    {
        return "gateway";
    }
    if v.contains("lg electronics")
        || v.contains("yamaha")
        || v.contains("sony")
        || h.starts_with("tv_")
        || h.starts_with("tv-")
        || h.contains("smarttv")
        || h.contains("htr")
        || h.contains("avr")
        || h.contains("chromecast")
        || h.contains("appletv")
        || h.contains("ps4")
        || h.contains("ps5")
    {
        return "tv";
    }
    if v.contains("synology")
        || v.contains("qnap")
        || v.contains("proxmox")
        || v.contains("qemu")
        || v.contains("vmware")
        || p.contains("proxmox")
        || p.contains("synology")
        || p.contains("smb")
        || h.contains("nas")
        || h.contains("diskstation")
        || h.contains("pve")
        || h.contains("server")
    {
        return "server";
    }
    if v.contains("brother")
        || v.contains("epson")
        || p.contains("printer")
        || h.contains("printer")
        || h.starts_with("hp")
    {
        return "printer";
    }
    if h.contains("pad")
        || h.contains("iphone")
        || h.contains("phone")
        || h.contains("galaxy")
        || h.contains("pixel")
        || h.contains("honor")
        || h.contains("android")
        || h.contains("redmi")
    {
        return "mobile";
    }
    if v.contains("espressif")
        || v.contains("shelly")
        || v.contains("hue")
        || v.contains("sonos")
        || v.contains("xiaomi")
        || h.contains("tado")
        || p.contains("homeassistant")
        || h.contains("cam")
        || h.contains("shelly")
        || h.contains("esp")
    {
        return "iot";
    }
    if v.contains("apple") || v.contains("samsung") || v.contains("google") {
        if h.contains("mac") || p.contains("ssh") {
            return "workstation";
        }
        return "mobile";
    }
    if v.contains("asustek")
        || v.contains("intel")
        || v.contains("dell")
        || v.contains("lenovo")
        || v.contains("raspberry")
        || v.contains("realtek")
        || h.contains("manf")
        || h.contains("sisco")
        || h.contains("laptop")
        || h.contains("desktop")
        || p.contains("ssh")
    {
        return "workstation";
    }

    "unknown"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_vendor_recognizes_major_prefixes() {
        assert_eq!(lookup_vendor("74:f9:2c:11:22:33"), "Ubiquiti");
        assert_eq!(lookup_vendor(" 8c-ed-e1-aa-bb-cc "), "Ubiquiti");
        assert_eq!(lookup_vendor("A4:83:E7:01:02:03"), "Apple");
        assert_eq!(lookup_vendor("A8:5E:45:01:02:03"), "ASUSTek");
        assert_eq!(lookup_vendor("18:69:45:01:02:03"), "Realtek 2.5GbE");
        assert_eq!(lookup_vendor("6C:1F:F7:01:02:03"), "Synology");
        assert_eq!(lookup_vendor("00:08:9B:01:02:03"), "QNAP");
        assert_eq!(lookup_vendor("B8:27:EB:01:02:03"), "Raspberry Pi");
        assert_eq!(lookup_vendor("4C:5E:0C:01:02:03"), "MikroTik");
        assert_eq!(lookup_vendor("50:C7:BF:01:02:03"), "TP-Link");
        assert_eq!(lookup_vendor("FC:22:F4:01:02:03"), "Zyxel");
        assert_eq!(lookup_vendor("00:E2:69:01:02:03"), "Router / OPNsense");
        assert_eq!(lookup_vendor("38:10:D5:01:02:03"), "AVM FRITZ!Box");
        assert_eq!(lookup_vendor("A4:2B:8C:01:02:03"), "Netgear");
        assert_eq!(lookup_vendor("00:1A:A1:01:02:03"), "Cisco");
        assert_eq!(lookup_vendor("00:A0:DE:01:02:03"), "Yamaha Audio");
        assert_eq!(lookup_vendor("20:17:42:01:02:03"), "LG Electronics");
        assert_eq!(lookup_vendor("B4:B2:91:01:02:03"), "LG Electronics");
        assert_eq!(lookup_vendor("38:CA:84:01:02:03"), "HP");
        assert_eq!(lookup_vendor("52:54:00:12:34:56"), "QEMU/KVM");
        assert_eq!(lookup_vendor("BC:24:11:12:34:56"), "Proxmox VE");
    }

    #[test]
    fn lookup_vendor_detects_private_and_unknown_mac() {
        assert_eq!(lookup_vendor("02:11:22:33:44:55"), "Private / Virtual MAC");
        assert_eq!(lookup_vendor("d6-aa-bb-cc-dd-ee"), "Private / Virtual MAC");
        assert_eq!(lookup_vendor("FA:00:11:22:33:44"), "Private / Virtual MAC");
        assert_eq!(lookup_vendor("1e:99:88:77:66:55"), "Private / Virtual MAC");
        assert_eq!(lookup_vendor("11:22:33:44:55:66"), "Unknown");
        assert_eq!(lookup_vendor("AA:BB"), "Unknown");
        assert_eq!(lookup_vendor(""), "Unknown");
    }

    #[test]
    fn classify_device_respects_priority() {
        // Explicit gateway has top priority
        assert_eq!(classify_device("Ubiquiti", "usw-flex", "", true), "gateway");

        // Switch and AP (AP takes precedence over Ubiquiti vendor)
        assert_eq!(classify_device("Unknown", "USW-Flex-Mini", "", false), "switch");
        assert_eq!(classify_device("TP-Link", "TL-SG108E", "", false), "switch");
        assert_eq!(classify_device("Ubiquiti", "U6-Pro", "", false), "ap");
        assert_eq!(classify_device("Zyxel", "NWA50AX", "", false), "ap");
        assert_eq!(classify_device("Ubiquiti", "unifi-box", "", false), "switch");

        // Gateway by vendor or hostname
        assert_eq!(classify_device("AVM FRITZ!Box", "fritz.box", "", false), "gateway");
        assert_eq!(classify_device("Router / OPNsense", "opnsense.lan", "", false), "gateway");

        // TV/Audio before Server (e.g. Yamaha/HTR or LG with SMB port)
        assert_eq!(classify_device("Yamaha Audio", "HTR-4072", "smb", false), "tv");
        assert_eq!(classify_device("LG Electronics", "nas-living", "smb", false), "tv");
        assert_eq!(classify_device("Unknown", "tv_living", "", false), "tv");
        assert_eq!(classify_device("Unknown", "ps5-console", "", false), "tv");

        // Server / NAS / Hypervisor
        assert_eq!(classify_device("Synology", "DS920", "", false), "server");
        assert_eq!(classify_device("Proxmox VE", "node1", "", false), "server");
        assert_eq!(classify_device("Unknown", "host", "smb,22", false), "server");

        // Printer, Mobile, IoT
        assert_eq!(classify_device("HP", "hp-laserjet", "", false), "printer");
        assert_eq!(classify_device("Brother Printer", "mfc", "", false), "printer");
        assert_eq!(classify_device("Unknown", "iPhone-Test", "", false), "mobile");
        assert_eq!(classify_device("Shelly IoT", "shelly1pm", "", false), "iot");
        assert_eq!(classify_device("Unknown", "tado-bridge", "", false), "iot");

        // Apple/Samsung/Google: workstation if mac or ssh, otherwise mobile
        assert_eq!(classify_device("Apple", "MacBook-Pro", "", false), "workstation");
        assert_eq!(classify_device("Apple", "device", "ssh", false), "workstation");
        assert_eq!(classify_device("Apple", "device", "", false), "mobile");
        assert_eq!(classify_device("Google", "nest-hub", "", false), "mobile");

        // Workstation and unknown fallback
        assert_eq!(classify_device("Realtek 2.5GbE", "office-pc", "", false), "workstation");
        assert_eq!(classify_device("Raspberry Pi", "pi4", "", false), "workstation");
        assert_eq!(classify_device("Unknown", "mystery-host", "", false), "unknown");
    }
}
