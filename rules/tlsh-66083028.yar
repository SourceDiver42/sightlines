rule Sightlines_tlsh_66083028_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-66083028"
        date = "2026-11-11"
        campaign = "tlsh-66083028"
        family = ""
        hash = "315ca61fa14ee17423089b01d473c0c5e4a4b7901731ade14324a50e6c0e6e87"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-66083028.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "PRAGMA journal_mode=WAL; PRAGMA wal_checkpoint(PASSIVE);" wide
        $s1 = "SELECT target_path, tab_url, total_bytes FROM downloads ORDER BY start_time DESC LIMIT 300;" wide
        $s2 = "SELECT origin_url, '', username_value, password_value, '' FROM logins WHERE length(password_value) >" wide
        $s3 = "SELECT origin_url, action_url, username_value, password_value, '' FROM logins WHERE length(password_" wide
        $s4 = "{\"username\": \"norhook Monitor\",\"avatar_url\": \"https://i.imgur.com/8Q5F5M4.png\",\"embeds\": [{\"title\": " wide
        $s5 = "SELECT host, name, path, value, expiry, isSecure, isHttpOnly FROM moz_cookies;" wide
        $s6 = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" wide
        $s7 = "SELECT url, title, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 500;" wide
        $s8 = "SELECT host_key, name, path, encrypted_value, '', 0, 0, 0 FROM cookies;" wide
        $s9 = "C:\\Program Files (x86)\\BraveSoftware\\Brave-Browser\\Application\\brave.exe" wide
        $s10 = "SELECT origin_url, action_url, username_value, password_value, signon_realm FROM logins WHERE length" wide
        $s11 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
