//! Shared test fixtures for the Froot Rust workspace.

/// A minimal, realistic `nmap -oX -` document with one host and three ports.
pub const NMAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - 10.0.0.5" start="1700000000" version="7.94">
  <host starttime="1700000000" endtime="1700000001">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames>
      <hostname name="app.lab.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="nginx" version="1.18.0" extrainfo="" method="probed" conf="10"/>
        <script id="http-title" output="Example App"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered" reason="no-response" reason_ttl="0"/>
        <service name="https" method="table" conf="3"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Linux 6.1"/>
    </hostscript>
  </host>
</nmaprun>
"#;
