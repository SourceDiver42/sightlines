rule Sightlines_contacted_25c64ee9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-25c64ee9"
        date = "2026-11-13"
        campaign = "contacted-25c64ee9"
        family = ""
        hash = "2ded996c2504f2e52c5cae14f63965f1486841ce7d35644c51e999460fe067c2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-25c64ee9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\"(PlayerExeLaunchTime|BrowserTrackerId|UserId|Username|DisplayName|CountryCode)\"\\s*:\\s*\"([^\"]*)\"" wide
        $s1 = "SOFTWARE\\WOW6432Node\\Famatech\\RadminVPN\\1.0\\Proxy" wide
        $s2 = "8737847465:AAEik4EcG0XjYeKw605Zscdsr3gSvalND54" wide
        $s3 = "SOFTWARE\\WOW6432Node\\Famatech\\RadminVPN\\1.0\\Firewall" wide
        $s4 = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}" wide
        $s5 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s6 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s7 = "ChaCha20-Poly1305 authentication failed (tag mismatch)." wide
        $s8 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s9 = "\\NETGATE Technologies\\BlackHaw\\Profiles" wide
        $s10 = "PROBE_ENC hr=0x%08X le=%u cipherLen=%u" ascii
        $s11 = "Content-Disposition: form-data; name=\"document\"; filename=\"" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1053696 and 12 of them
}
